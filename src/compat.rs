//! Compatibility adapters for Checkmk Raw agent output (port 6556 / push),
//! Prometheus text exposition, and OpenTelemetry OTLP/HTTP JSON metrics.

use rustmon::{
    protocol::{Limits, Metric, Snapshot, Unit},
    valid_id,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

fn sanitize_id(raw: &str, prefix: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    let trimmed = clean.trim_matches('_');
    let out = if trimmed.is_empty() {
        format!("{prefix}metric")
    } else if valid_id(trimmed) {
        trimmed.to_string()
    } else {
        format!("{prefix}{trimmed}")
    };
    out.chars().take(100).collect()
}

pub fn parse_checkmk_agent(site: &str, host: &str, text: &str) -> Option<Snapshot> {
    if !valid_id(site) || !valid_id(host) {
        return None;
    }
    let mut section = "";
    let mut cmk_ver = String::new();
    let mut agent_os = String::new();
    let mut uptime_s: Option<f64> = None;
    let mut disk_pct: Option<f64> = None;
    let mut mem_kb: BTreeMap<String, f64> = BTreeMap::new();
    let mut cpu_pct: Option<f64> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix("<<<").and_then(|s| s.strip_suffix(">>>")) {
            section = sec.split(':').next().unwrap_or("").trim();
            continue;
        }
        match section {
            "check_mk" => {
                if let Some(v) = line.strip_prefix("Version:") {
                    cmk_ver = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("AgentOS:") {
                    agent_os = v.trim().to_string();
                }
            }
            "uptime" => {
                if uptime_s.is_none() {
                    if let Some(v) = line
                        .split_whitespace()
                        .next()
                        .and_then(|t| t.parse::<f64>().ok())
                    {
                        if (0.0..=1e15).contains(&v) {
                            uptime_s = Some(v);
                        }
                    }
                }
            }
            "df" => {
                if line.starts_with('[') {
                    continue;
                }
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 6 && *cols.last().unwrap_or(&"") == "/" {
                    if let Some(pct_s) = cols[cols.len() - 2].strip_suffix('%') {
                        if let Ok(v) = pct_s.parse::<f64>() {
                            if (0.0..=100.0).contains(&v) {
                                disk_pct = Some(v);
                            }
                        }
                    }
                }
            }
            "mem" => {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 2 {
                    let key = cols[0].trim_end_matches(':');
                    if let Ok(v) = cols[1].parse::<f64>() {
                        mem_kb.insert(key.to_string(), v);
                    }
                }
            }
            "cpu" => {
                if cpu_pct.is_none() {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if let Some(load1) = cols.first().and_then(|t| t.parse::<f64>().ok()) {
                        let cores = cols
                            .get(5)
                            .and_then(|t| t.parse::<f64>().ok())
                            .unwrap_or(1.0)
                            .max(1.0);
                        cpu_pct = Some(((load1 / cores) * 100.0).clamp(0.0, 100.0));
                    }
                }
            }
            _ => {}
        }
    }

    let mem_pct = mem_kb
        .get("MemTotal")
        .copied()
        .filter(|&t| t > 0.0)
        .and_then(|total| {
            let avail = mem_kb.get("MemAvailable").copied().or_else(|| {
                let free = mem_kb.get("MemFree").copied()?;
                let buf = mem_kb.get("Buffers").copied().unwrap_or(0.0);
                let cached = mem_kb.get("Cached").copied().unwrap_or(0.0);
                Some(free + buf + cached)
            })?;
            Some((100.0 * (1.0 - avail / total)).clamp(0.0, 100.0))
        });

    let mut metrics = Vec::new();
    if let Some(v) = cpu_pct {
        metrics.push(Metric::usage("CPU", (v * 100.0).round() / 100.0));
    }
    if let Some(v) = mem_pct {
        metrics.push(Metric::usage("Memory", (v * 100.0).round() / 100.0));
    }
    if let Some(v) = disk_pct {
        metrics.push(Metric::usage("Filesystem /", v));
    }
    if let Some(v) = uptime_s {
        metrics.push(Metric {
            id: "Uptime".into(),
            unit: Unit::Seconds,
            value: Some(v),
            limits: None,
        });
    }
    if metrics.is_empty() {
        return None;
    }

    let inv = serde_json::json!({
        "software": {
            "adapter": "checkmk-raw",
            "os": if agent_os.is_empty() { "unknown" } else { &agent_os },
            "checkmk_version": if cmk_ver.is_empty() { "unknown" } else { &cmk_ver }
        }
    });
    let snap = Snapshot {
        version: 2,
        site: site.to_string(),
        host: host.to_string(),
        complete: true,
        metrics,
        inventory: Some(inv),
    };
    snap.valid().then_some(snap)
}

pub fn parse_prometheus_text(site: &str, host: &str, text: &str) -> Option<Snapshot> {
    if !valid_id(site) || !valid_id(host) {
        return None;
    }
    let mut metrics = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut apps = BTreeMap::new();
    let mut cloud = BTreeMap::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let Some(val_str) = rhs.split_whitespace().next() else {
            continue;
        };
        let Ok(val) = val_str.parse::<f64>() else {
            continue;
        };
        if !val.is_finite() {
            continue;
        }

        let (raw_name, labels) = if let Some((name, rest)) = lhs.split_once('{') {
            (name, rest.strip_suffix('}').unwrap_or(rest))
        } else {
            (lhs, "")
        };

        for pair in labels.split(',').filter(|p| !p.trim().is_empty()) {
            if let Some((k, v)) = pair.split_once('=') {
                let key = k.trim();
                let clean_v = v.trim().trim_matches('"');
                if matches!(key, "app" | "service" | "workload") && !clean_v.is_empty() {
                    apps.insert(clean_v.to_string(), "up".to_string());
                } else if matches!(key, "cloud" | "provider" | "region") && !clean_v.is_empty() {
                    cloud.insert(key.to_string(), clean_v.to_string());
                }
            }
        }

        let id = sanitize_id(raw_name, "prom_");
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let lower = raw_name.to_ascii_lowercase();
        let (unit, limits) = if lower.contains("celsius") || lower.contains("temp") {
            (
                Unit::Celsius,
                Some(Limits {
                    warn: 75.0,
                    crit: 85.0,
                }),
            )
        } else if lower.ends_with("_ms") || lower.contains("latency_ms") {
            (Unit::Ms, None)
        } else if lower.ends_with("_seconds") || lower.contains("uptime") {
            (Unit::Seconds, None)
        } else if (0.0..=100.0).contains(&val) {
            (
                Unit::Percent,
                (lower.contains("usage") || lower.contains("util") || lower.contains("percent"))
                    .then_some(Limits {
                        warn: 80.0,
                        crit: 95.0,
                    }),
            )
        } else {
            (Unit::Seconds, None)
        };

        let m = Metric {
            id,
            unit,
            value: Some(val),
            limits,
        };
        metrics.push(m);
        if metrics.len() >= 64 {
            break;
        }
    }

    if metrics.is_empty() {
        return None;
    }

    let mut inv = serde_json::json!({
        "software": { "adapter": "prometheus" }
    });
    if !apps.is_empty() {
        inv["applications"] = serde_json::json!(apps);
    }
    if !cloud.is_empty() {
        inv["cloud"] = serde_json::json!(cloud);
    }

    let snap = Snapshot {
        version: 2,
        site: site.to_string(),
        host: host.to_string(),
        complete: false,
        metrics,
        inventory: Some(inv),
    };
    snap.valid().then_some(snap)
}

fn otlp_attr(attrs: &[Value], key: &str) -> Option<String> {
    for item in attrs {
        if item.get("key").and_then(Value::as_str) == Some(key) {
            let v = item.get("value")?;
            if let Some(s) = v.get("stringValue").and_then(Value::as_str) {
                return Some(s.to_string());
            }
        }
    }
    None
}

pub fn parse_otlp_json(body: &Value) -> Vec<Snapshot> {
    let mut out = Vec::new();
    let Some(res_metrics) = body.get("resourceMetrics").and_then(Value::as_array) else {
        return out;
    };
    for rm in res_metrics.iter().take(20) {
        let attrs = rm
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let raw_site = otlp_attr(attrs, "deployment.environment").unwrap_or_else(|| "otel".into());
        let raw_host = otlp_attr(attrs, "host.name")
            .or_else(|| otlp_attr(attrs, "service.name"))
            .unwrap_or_else(|| "otel-node".into());
        let site = sanitize_id(&raw_site, "site_");
        let host = sanitize_id(&raw_host, "host_");

        let mut metrics = Vec::new();
        let mut seen = HashSet::new();
        if let Some(scopes) = rm.get("scopeMetrics").and_then(Value::as_array) {
            for sm in scopes {
                let Some(items) = sm.get("metrics").and_then(Value::as_array) else {
                    continue;
                };
                for item in items {
                    let Some(name) = item.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let unit_raw = item.get("unit").and_then(Value::as_str).unwrap_or("");
                    let dps = item
                        .get("gauge")
                        .or_else(|| item.get("sum"))
                        .and_then(|g| g.get("dataPoints"))
                        .and_then(Value::as_array);
                    let Some(last_dp) = dps.and_then(|a| a.last()) else {
                        continue;
                    };
                    let val = last_dp
                        .get("asDouble")
                        .and_then(Value::as_f64)
                        .or_else(|| {
                            last_dp
                                .get("asInt")
                                .and_then(|v| v.as_i64().map(|n| n as f64))
                        })
                        .or_else(|| {
                            last_dp
                                .get("asInt")
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse::<f64>().ok())
                        });
                    let Some(v) = val.filter(|x| x.is_finite()) else {
                        continue;
                    };
                    let id = sanitize_id(name, "otel_");
                    if !seen.insert(id.clone()) {
                        continue;
                    }
                    let unit = if unit_raw == "%"
                        || unit_raw == "percent"
                        || (name.contains("utilization") && (0.0..=100.0).contains(&v))
                    {
                        Unit::Percent
                    } else if unit_raw == "ms" || name.ends_with(".ms") {
                        Unit::Ms
                    } else if unit_raw == "Cel" || unit_raw == "C" || name.contains("temp") {
                        Unit::Celsius
                    } else {
                        Unit::Seconds
                    };
                    metrics.push(Metric {
                        id,
                        unit,
                        value: Some(v),
                        limits: None,
                    });
                    if metrics.len() >= 64 {
                        break;
                    }
                }
            }
        }
        if metrics.is_empty() {
            continue;
        }
        let inv = serde_json::json!({
            "software": { "adapter": "otlp" },
            "applications": {
                "service": otlp_attr(attrs, "service.name").unwrap_or_else(|| host.clone())
            },
            "cloud": {
                "provider": otlp_attr(attrs, "cloud.provider").unwrap_or_else(|| "on-premise".into()),
                "region": otlp_attr(attrs, "cloud.region").unwrap_or_else(|| "local".into())
            }
        });
        let snap = Snapshot {
            version: 2,
            site,
            host,
            complete: false,
            metrics,
            inventory: Some(inv),
        };
        if snap.valid() {
            out.push(snap);
        }
    }
    out
}

#[cfg(feature = "server")]
pub async fn pull_checkmk(site: &str, host: &str, addr: &str) -> Option<Snapshot> {
    use tokio::io::AsyncReadExt;
    if !super::snmp::allowed(addr) {
        return None;
    }
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .ok()?
    .ok()?;
    let mut buf = Vec::with_capacity(8192);
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.take(131_072).read_to_end(&mut buf),
    )
    .await
    .ok()?
    .ok()?;
    let text = String::from_utf8_lossy(&buf);
    parse_checkmk_agent(site, host, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_checkmk_prometheus_and_otlp() {
        let cmk_raw = "\
<<<check_mk>>>
Version: 2.3.0p14
AgentOS: linux
<<<uptime>>>
43210.5 12000.0
<<<df>>>
/dev/sda1 ext4 20971520 8388608 11534336 42% /
<<<mem>>>
MemTotal: 8000000 kB
MemAvailable: 2000000 kB
<<<cpu>>>
1.00 0.90 0.80 1/150 999 4
";
        let s = parse_checkmk_agent("dc1", "cmk-node", cmk_raw).unwrap();
        assert!(s.valid());
        assert_eq!(
            s.metrics
                .iter()
                .find(|m| m.id == "CPU")
                .and_then(|m| m.value),
            Some(25.0)
        );
        assert_eq!(
            s.metrics
                .iter()
                .find(|m| m.id == "Memory")
                .and_then(|m| m.value),
            Some(75.0)
        );
        assert_eq!(
            s.metrics
                .iter()
                .find(|m| m.id == "Filesystem /")
                .and_then(|m| m.value),
            Some(42.0)
        );

        let prom = "# TYPE node_cpu_usage_percent gauge\nnode_cpu_usage_percent{app=\"billing\",cloud=\"aws\",region=\"ap-southeast-1\"} 64.5\napp_latency_ms{app=\"billing\"} 12.3\n";
        let ps = parse_prometheus_text("dc1", "prom-node", prom).unwrap();
        assert!(ps.valid());
        assert_eq!(ps.metrics.len(), 2);

        let otlp = serde_json::json!({
            "resourceMetrics": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "orders-api" } },
                        { "key": "host.name", "value": { "stringValue": "vm-orders-01" } },
                        { "key": "cloud.provider", "value": { "stringValue": "gcp" } },
                        { "key": "cloud.region", "value": { "stringValue": "asia-southeast2" } }
                    ]
                },
                "scopeMetrics": [{
                    "metrics": [{
                        "name": "system.cpu.utilization",
                        "unit": "%",
                        "gauge": { "dataPoints": [{ "asDouble": 33.2 }] }
                    }]
                }]
            }]
        });
        let os = parse_otlp_json(&otlp);
        assert_eq!(os.len(), 1);
        assert_eq!(os[0].host, "vm-orders-01");
        assert_eq!(os[0].metrics[0].value, Some(33.2));
    }
}
