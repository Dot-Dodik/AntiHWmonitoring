//! Compatibility adapters for Checkmk Raw agent output (port 6556 / push),
//! Prometheus text exposition, and OpenTelemetry OTLP/HTTP JSON metrics.

use rustmon::{
    protocol::{Limits, Metric, Snapshot, Unit},
    valid_id, valid_service_id,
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

fn clean_summary(s: &str) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in s.trim().chars() {
        let safe = match ch {
            '<' | '>' => ' ',
            c if c.is_control() => ' ',
            c => c,
        };
        if safe == ' ' {
            if !prev_space && !out.is_empty() {
                if out.len() >= 2048 {
                    break;
                }
                out.push(' ');
            }
            prev_space = true;
        } else {
            if out.len() + safe.len_utf8() > 2048 {
                break;
            }
            out.push(safe);
            prev_space = false;
        }
    }
    out.trim().to_string()
}

fn clean_perfdata(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > 4096 {
            break;
        }
        out.push(safe);
    }
    let res = out.trim().to_string();
    (!res.is_empty()).then_some(res)
}

fn clean_service_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if (0x20..=0x7e).contains(&(c as u32)) && !matches!(c, '<' | '>' | '"' | '\'' | '\\') {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    cleaned.trim().to_string()
}

fn parse_perf_num(token: &str) -> Option<(f64, Option<Unit>)> {
    let t = token.trim();
    if t.is_empty() {
        return None;
    }
    let (num_str, unit) = if let Some(s) = t.strip_suffix("ms") {
        (s, Some(Unit::Ms))
    } else if let Some(s) = t.strip_suffix("dBm") {
        (s, Some(Unit::Dbm))
    } else if let Some(s) = t.strip_suffix('%') {
        (s, Some(Unit::Percent))
    } else if let Some(s) = t.strip_suffix("°C") {
        (s, Some(Unit::Celsius))
    } else if let Some(s) = t.strip_suffix('C') {
        (s, Some(Unit::Celsius))
    } else if let Some(s) = t.strip_suffix("rpm") {
        (s, Some(Unit::Rpm))
    } else if let Some(s) = t.strip_suffix("RPM") {
        (s, Some(Unit::Rpm))
    } else if let Some(s) = t.strip_suffix('s') {
        (s, Some(Unit::Seconds))
    } else {
        let stripped = t.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        (stripped, None)
    };
    num_str.parse::<f64>().ok().map(|v| (v, unit))
}

fn parse_perfdata_first(perf: &str, svc: &str) -> (Option<f64>, Unit, Option<Limits>) {
    let first = perf.split('|').next().unwrap_or("").trim();
    if first.is_empty() || first == "-" {
        return (None, Unit::Seconds, None);
    }
    let Some((perf_key, rhs)) = first.split_once('=') else {
        return (None, Unit::Seconds, None);
    };
    let parts: Vec<&str> = rhs.split(';').collect();
    let Some((val, parsed_unit)) = parse_perf_num(parts.first().copied().unwrap_or("")) else {
        return (None, Unit::Seconds, None);
    };
    let lower_svc = svc.to_ascii_lowercase();
    let lower_key = perf_key.to_ascii_lowercase();
    let unit = parsed_unit.unwrap_or_else(|| {
        if lower_svc.contains("temp") || lower_key.contains("temp") {
            Unit::Celsius
        } else if lower_svc.contains("fan")
            && (lower_key.contains("fan") || lower_key.contains("rpm"))
        {
            Unit::Rpm
        } else if lower_svc.contains("ping")
            || lower_svc.contains("rtt")
            || lower_key.contains("rta")
        {
            Unit::Ms
        } else if lower_svc.contains("cpu")
            || lower_svc.contains("ram")
            || lower_svc.contains("memory")
            || lower_svc.contains("storage")
            || lower_svc.contains("battery")
            || lower_svc.contains("health")
        {
            Unit::Percent
        } else {
            Unit::Seconds
        }
    });
    let value = unit.accepts(val).then_some((val * 100.0).round() / 100.0);
    let warn = parts.get(1).and_then(|s| parse_perf_num(s)).map(|x| x.0);
    let crit = parts.get(2).and_then(|s| parse_perf_num(s)).map(|x| x.0);
    let limits = match (warn, crit) {
        (Some(w), Some(c)) if w != c && unit.accepts(w) && unit.accepts(c) => {
            Some(Limits { warn: w, crit: c })
        }
        _ => None,
    };
    (value, unit, limits)
}

fn parse_checkmk_local_line(line: &str) -> Option<Metric> {
    let mut rest = line.trim_start();
    let status_end = rest.find(char::is_whitespace)?;
    let status_tok = &rest[..status_end];
    rest = rest[status_end..].trim_start();
    let (svc_raw, after_svc) = if let Some(after_quote) = rest.strip_prefix('"') {
        if let Some(q_end) = after_quote.find('"') {
            (&after_quote[..q_end], after_quote[q_end + 1..].trim_start())
        } else {
            let end = after_quote
                .find(char::is_whitespace)
                .unwrap_or(after_quote.len());
            (&after_quote[..end], after_quote[end..].trim_start())
        }
    } else {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        (&rest[..end], rest[end..].trim_start())
    };
    let id = clean_service_name(svc_raw);
    if !valid_service_id(&id) {
        return None;
    }
    let (perf_tok, summary_raw) = match after_svc.find(char::is_whitespace) {
        Some(idx) => (&after_svc[..idx], after_svc[idx..].trim()),
        None => (after_svc.trim(), ""),
    };
    let (value, unit, limits) = parse_perfdata_first(perf_tok, &id);
    let state_label = match status_tok {
        "0" => "OK",
        "1" => "WARN",
        "2" => "CRIT",
        "3" => "UNKNOWN",
        "P" | "p" => match (value, &limits) {
            (Some(v), Some(l)) => {
                if l.warn < l.crit {
                    rustmon::severity(v, l.warn, l.crit)
                } else {
                    rustmon::severity(-v, -l.warn, -l.crit)
                }
            }
            _ => "OK",
        },
        _ => return None,
    };
    let summary = clean_summary(summary_raw);
    let perfdata = clean_perfdata(perf_tok);
    Some(Metric {
        id,
        unit,
        value,
        limits,
        summary: (!summary.is_empty()).then_some(summary),
        perfdata,
        state_override: Some(state_label.to_string()),
    })
}

fn parse_local_cached_expired(sec_header: &str, now_unix: u64) -> Option<bool> {
    for opt in sec_header.split(':').skip(1) {
        let opt = opt.trim();
        if let Some(inner) = opt
            .strip_prefix("cached(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let (stamp_s, ttl_s) = inner.split_once(',')?;
            let stamp: u64 = stamp_s.trim().parse().ok()?;
            let ttl: u64 = ttl_s.trim().parse().ok()?;
            let expired =
                stamp > now_unix.saturating_add(60) || stamp.saturating_add(ttl) < now_unix;
            return Some(expired);
        }
    }
    Some(false)
}

fn parse_win_kv(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    let key = k.trim();
    let val = v.trim();
    (!key.is_empty()).then_some((key, val))
}

fn push_kv_obj(items: &mut Vec<BTreeMap<String, String>>, key: &str, val: &str, reset_key: &str) {
    if key == reset_key && items.last().is_some_and(|m| m.contains_key(reset_key)) {
        items.push(BTreeMap::new());
    }
    if items.is_empty() {
        items.push(BTreeMap::new());
    }
    if !val.is_empty() {
        items
            .last_mut()
            .unwrap()
            .insert(key.to_string(), val.to_string());
    }
}

pub fn parse_checkmk_agent(site: &str, host: &str, text: &str) -> Option<Snapshot> {
    let now_unix = u64::try_from(rustmon::now_unix().max(0)).unwrap_or(0);
    parse_checkmk_agent_full(site, host, text, now_unix)
        .ok()
        .map(|(snap, _)| snap)
}

#[cfg(test)]
pub fn parse_checkmk_agent_at(
    site: &str,
    host: &str,
    text: &str,
    now_unix: u64,
) -> Option<Snapshot> {
    parse_checkmk_agent_full(site, host, text, now_unix)
        .ok()
        .map(|(snap, _)| snap)
}

pub fn parse_checkmk_agent_full(
    site: &str,
    host: &str,
    text: &str,
    now_unix: u64,
) -> Result<(Snapshot, Option<Value>), String> {
    parse_checkmk_agent_impl(site, host, text, now_unix, true)
}

pub fn parse_checkmk_agent_pull(
    site: &str,
    host: &str,
    text: &str,
    now_unix: u64,
) -> Result<(Snapshot, Option<Value>), String> {
    parse_checkmk_agent_impl(site, host, text, now_unix, false)
}

fn parse_checkmk_agent_impl(
    site: &str,
    host: &str,
    text: &str,
    now_unix: u64,
    strict_hostname: bool,
) -> Result<(Snapshot, Option<Value>), String> {
    if !valid_id(site) || !valid_id(host) {
        return Err("site atau host tidak valid".to_string());
    }
    let mut section = "";
    let mut local_expired = false;
    let mut cmk_ver = String::new();
    let mut agent_os = String::new();
    let mut reported_hostname = String::new();
    let mut uptime_s: Option<f64> = None;
    let mut disk_pct: Option<f64> = None;
    let mut mem_kb: BTreeMap<String, f64> = BTreeMap::new();
    let mut cpu_pct: Option<f64> = None;
    let mut local_metrics: Vec<Metric> = Vec::new();
    let mut local_seen: HashSet<String> = HashSet::new();
    let mut win_os_line = String::new();
    let mut win_sys: BTreeMap<String, String> = BTreeMap::new();
    let mut win_cs: BTreeMap<String, String> = BTreeMap::new();
    let mut win_bios: BTreeMap<String, String> = BTreeMap::new();
    let mut win_cpu: BTreeMap<String, String> = BTreeMap::new();
    let mut win_disks: Vec<BTreeMap<String, String>> = Vec::new();
    let mut win_gpus: Vec<BTreeMap<String, String>> = Vec::new();
    let mut win_packages: Vec<Value> = Vec::new();
    let mut seen_pkgs: HashSet<(String, String)> = HashSet::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix("<<<").and_then(|s| s.strip_suffix(">>>")) {
            section = sec.split(':').next().unwrap_or("").trim();
            local_expired = if section == "local" {
                parse_local_cached_expired(sec, now_unix)
                    .ok_or_else(|| "header cached() pada <<<local>>> tidak valid".to_string())?
            } else {
                false
            };
            continue;
        }
        match section {
            "check_mk" => {
                if let Some(v) = line.strip_prefix("Version:") {
                    cmk_ver = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("AgentOS:") {
                    agent_os = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("Hostname:") {
                    let reported = v.trim();
                    if !reported.is_empty() {
                        reported_hostname = reported.to_string();
                        if strict_hostname && !reported.eq_ignore_ascii_case(host) {
                            return Err(format!(
                                "Hostname agent berbeda: '{reported}' (isi Host name = '{reported}')"
                            ));
                        }
                    }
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
            "local" if local_metrics.len() < 512 => {
                if let Some(mut m) = parse_checkmk_local_line(line) {
                    if !local_seen.insert(m.id.clone()) {
                        return Err(format!("duplikasi service lokal '{}'", m.id));
                    }
                    if local_expired {
                        m.state_override = Some("UNKNOWN".to_string());
                        let prefix = "[cached expired]";
                        let prev = m.summary.take().unwrap_or_default();
                        m.summary = Some(if prev.is_empty() {
                            prefix.to_string()
                        } else {
                            clean_summary(&format!("{prefix} {prev}"))
                        });
                    }
                    local_metrics.push(m);
                }
            }
            "win_os" if win_os_line.is_empty() => {
                win_os_line = line.to_string();
            }
            "win_system" => {
                if let Some((k, v)) = parse_win_kv(line) {
                    win_sys.insert(k.to_string(), v.to_string());
                }
            }
            "win_computersystem" => {
                if let Some((k, v)) = parse_win_kv(line) {
                    win_cs.insert(k.to_string(), v.to_string());
                }
            }
            "win_bios" => {
                if let Some((k, v)) = parse_win_kv(line) {
                    win_bios.insert(k.to_string(), v.to_string());
                }
            }
            "win_cpuinfo" => {
                if let Some((k, v)) = parse_win_kv(line) {
                    if !v.is_empty() {
                        win_cpu
                            .entry(k.to_string())
                            .or_insert_with(|| v.to_string());
                    }
                }
            }
            "win_disks" if win_disks.len() < 16 => {
                if let Some((k, v)) = parse_win_kv(line) {
                    push_kv_obj(&mut win_disks, k, v, "Manufacturer");
                }
            }
            "win_video" if win_gpus.len() < 8 => {
                if let Some((k, v)) = parse_win_kv(line) {
                    push_kv_obj(&mut win_gpus, k, v, "Name");
                }
            }
            "win_reg_uninstall" if win_packages.len() < 400 => {
                let cols: Vec<&str> = line.split('|').collect();
                let name = cols.first().copied().unwrap_or("").trim();
                let ver = cols.get(4).copied().unwrap_or("").trim();
                if !name.is_empty()
                    && seen_pkgs.insert((name.to_ascii_lowercase(), ver.to_string()))
                {
                    let pub_s = cols.get(1).copied().unwrap_or("").trim();
                    let loc = cols.get(2).copied().unwrap_or("").trim();
                    let size_kb = cols
                        .get(5)
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                    let idate = cols.get(6).copied().unwrap_or("").trim();
                    let lang = cols.get(7).copied().unwrap_or("").trim();
                    win_packages.push(serde_json::json!({
                        "name": name,
                        "version": ver,
                        "publisher": pub_s,
                        "install_date": idate,
                        "size_kb": size_kb,
                        "path": loc,
                        "language": lang,
                    }));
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
    let mut seen_ids = HashSet::new();
    if let Some(v) = cpu_pct {
        let mut m = Metric::usage("CPU", (v * 100.0).round() / 100.0);
        m.summary = Some(format!("Total utilization: {v:.1}%"));
        seen_ids.insert(m.id.clone());
        metrics.push(m);
    }
    if let Some(v) = mem_pct {
        let mut m = Metric::usage("Memory", (v * 100.0).round() / 100.0);
        m.summary = Some(format!("RAM used: {v:.1}%"));
        seen_ids.insert(m.id.clone());
        metrics.push(m);
    }
    if let Some(v) = disk_pct {
        let mut m = Metric::usage("Filesystem /", v);
        m.summary = Some(format!("Used: {v:.1}% of /"));
        seen_ids.insert(m.id.clone());
        metrics.push(m);
    }
    if let Some(v) = uptime_s {
        let m = Metric {
            id: "Uptime".into(),
            unit: Unit::Seconds,
            value: Some(v),
            limits: None,
            summary: Some(format!("Up for {v:.0} seconds")),
            perfdata: None,
            state_override: None,
        };
        seen_ids.insert(m.id.clone());
        metrics.push(m);
    }
    for m in local_metrics {
        if metrics.len() >= 512 {
            break;
        }
        if seen_ids.insert(m.id.clone()) {
            metrics.push(m);
        }
    }
    if metrics.is_empty() {
        return Err("tidak ada metrik yang bisa dibaca dari output agent".to_string());
    }

    let compact_inv = serde_json::json!({
        "software": {
            "adapter": "checkmk-raw",
            "os": if agent_os.is_empty() { "unknown" } else { &agent_os },
            "checkmk_version": if cmk_ver.is_empty() { "unknown" } else { &cmk_ver },
            "reported_hostname": reported_hostname,
        }
    });

    let has_rich_inv = !win_os_line.is_empty()
        || !win_sys.is_empty()
        || !win_cs.is_empty()
        || !win_bios.is_empty()
        || !win_cpu.is_empty()
        || !win_disks.is_empty()
        || !win_gpus.is_empty()
        || !win_packages.is_empty();
    let rich_inv = if has_rich_inv {
        win_packages.sort_by(|a, b| {
            let an = a
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let bn = b
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            an.cmp(&bn)
        });
        let os_cols: Vec<&str> = win_os_line.split('|').collect();
        let mem_total_mb = mem_kb
            .get("MemTotal")
            .map(|kb| (kb / 1024.0).round() as u64)
            .unwrap_or(0);
        let storage_devices: Vec<Value> = win_disks
            .iter()
            .filter_map(|d| {
                let model = d.get("Model").cloned().unwrap_or_default();
                if model.is_empty() {
                    return None;
                }
                let size_bytes = d
                    .get("Size")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                Some(serde_json::json!({
                    "model": model,
                    "manufacturer": d.get("Manufacturer").cloned().unwrap_or_default(),
                    "interface": d.get("InterfaceType").cloned().unwrap_or_default(),
                    "media_type": d.get("MediaType").cloned().unwrap_or_default(),
                    "serial": d.get("SerialNumber").cloned().unwrap_or_default(),
                    "size_bytes": size_bytes,
                }))
            })
            .collect();
        let gpu_list: Vec<Value> = win_gpus
            .iter()
            .filter_map(|g| {
                let name = g.get("Name").cloned().unwrap_or_default();
                if name.is_empty() {
                    return None;
                }
                Some(serde_json::json!({
                    "name": name,
                    "driver_version": g.get("DriverVersion").cloned().unwrap_or_default(),
                    "memory_bytes": g.get("AdapterRAM").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
                }))
            })
            .collect();
        Some(serde_json::json!({
            "hardware": {
                "arch": os_cols.get(3).copied().unwrap_or("unknown"),
                "cpu": win_cpu.get("Name").cloned().unwrap_or_default(),
                "cpu_cores": format!(
                    "{} cores / {} threads",
                    win_cpu.get("NumberOfCores").map(String::as_str).unwrap_or("-"),
                    win_cpu.get("NumberOfLogicalProcessors").map(String::as_str).unwrap_or("-")
                ),
                "memory_total_mb": mem_total_mb,
                "processor": {
                    "model": win_cpu.get("Name").cloned().unwrap_or_default(),
                    "vendor": win_cpu.get("Manufacturer").cloned().unwrap_or_default(),
                    "max_mhz": win_cpu.get("MaxClockSpeed").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
                    "cores": win_cpu.get("NumberOfCores").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
                    "threads": win_cpu.get("NumberOfLogicalProcessors").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
                    "l2_cache_kb": win_cpu.get("L2CacheSize").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
                    "l3_cache_kb": win_cpu.get("L3CacheSize").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
                    "architecture": os_cols.get(3).copied().unwrap_or(""),
                },
                "system": {
                    "manufacturer": win_cs.get("Manufacturer").or_else(|| win_sys.get("Manufacturer")).cloned().unwrap_or_default(),
                    "model": win_cs.get("Model").or_else(|| win_sys.get("Model")).cloned().unwrap_or_default(),
                    "serial": win_bios.get("SerialNumber").or_else(|| win_sys.get("SerialNumber")).cloned().unwrap_or_default(),
                    "product": win_sys.get("Name").cloned().unwrap_or_default(),
                },
                "bios": {
                    "vendor": win_bios.get("Manufacturer").cloned().unwrap_or_default(),
                    "version": win_bios.get("SMBIOSBIOSVersion").cloned().unwrap_or_default(),
                    "serial": win_bios.get("SerialNumber").cloned().unwrap_or_default(),
                },
                "storage_devices": storage_devices,
                "gpu": gpu_list,
            },
            "software": {
                "adapter": "checkmk-raw",
                "os": os_cols.get(1).copied().filter(|s| !s.is_empty()).unwrap_or(if agent_os.is_empty() { "unknown" } else { &agent_os }),
                "version": os_cols.get(2).copied().unwrap_or(""),
                "arch": os_cols.get(3).copied().unwrap_or(""),
                "install_date": os_cols.get(6).copied().unwrap_or(""),
                "agent_version": if cmk_ver.is_empty() { "unknown" } else { &cmk_ver },
                "checkmk_version": if cmk_ver.is_empty() { "unknown" } else { &cmk_ver },
                "packages": win_packages,
            }
        }))
    } else {
        None
    };

    let snap = Snapshot {
        version: 2,
        site: site.to_string(),
        host: host.to_string(),
        complete: true,
        metrics,
        inventory: Some(compact_inv),
    };
    if !snap.valid() {
        return Err("snapshot Checkmk tidak lolos validasi".to_string());
    }
    Ok((snap, rich_inv))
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
            summary: None,
            perfdata: None,
            state_override: None,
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
                        summary: None,
                        perfdata: None,
                        state_override: None,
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
pub async fn pull_checkmk_full(
    site: &str,
    host: &str,
    addr: &str,
) -> Result<(Snapshot, Option<Value>), String> {
    use tokio::io::AsyncReadExt;
    if !super::snmp::allowed(addr) {
        return Err(
            "alamat IP harus privat (LAN/RFC1918) atau loopback dengan port valid".to_string(),
        );
    }
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map_err(|_| format!("timeout koneksi TCP ke {addr}"))?
    .map_err(|e| format!("koneksi TCP ke {addr} gagal: {e}"))?;
    let mut head = [0u8; 2];
    let mut stream = stream;
    match tokio::time::timeout(
        std::time::Duration::from_secs(6),
        stream.read_exact(&mut head),
    )
    .await
    {
        Ok(Ok(_)) => {
            if &head == b"16" {
                return Err(format!(
                    "Agent di {addr} aktif dalam mode mTLS (header '16' — sudah terdaftar di Checkmk). Pilih tipe 'BMS / Checkmk Agent mTLS (6556)' setelah mendaftarkan agent ke Agent CA AntiHWmonitoring, atau set tls.mode = \"disabled\" pada PC tersebut."
                ));
            }
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(
                "agent menutup koneksi tanpa data (cek firewall / allowed_servers / mTLS)"
                    .to_string(),
            );
        }
        Ok(Err(e)) => {
            return Err(format!("gagal membaca respons dari {addr}: {e}"));
        }
        Err(_) => {
            return Err(format!("timeout membaca respons dari {addr}"));
        }
    }
    let mut buf = Vec::with_capacity(8192);
    buf.extend_from_slice(&head);
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        stream.take(2_097_151).read_to_end(&mut buf),
    )
    .await
    .map_err(|_| format!("timeout membaca sisa respons dari {addr}"))?
    .map_err(|e| format!("gagal membaca respons dari {addr}: {e}"))?;
    if buf.len() > 2_097_152 {
        return Err("ukuran output agent melebihi batas 2 MiB".to_string());
    }
    if !buf.ends_with(b"\n") {
        buf.push(b'\n');
    }
    let text = String::from_utf8_lossy(&buf);
    if !text.lines().any(|l| l.trim().starts_with("<<<check_mk")) {
        return Err(
            "respons bukan output Checkmk/BMS Agent (header <<<check_mk>>> tidak ditemukan)"
                .to_string(),
        );
    }
    let now_unix = u64::try_from(rustmon::now_unix().max(0)).unwrap_or(0);
    parse_checkmk_agent_pull(site, host, &text, now_unix)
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

        let cmk_local = concat!(
            "<<<check_mk>>>\nVersion: 2.5.0p14\nAgentOS: windows\n",
            "<<<uptime>>>\n3600\n",
            "<<<local>>>\n",
            "0 \"Agent_Status\" - Agent: V1.3.8 | Role: Branch Client | Build: 2026\n",
            "1 \"RAM_Usage\" ram_pct=78.5%;75;90 RAM 78.5% Used (25.1 / 32.0 GB)\n",
            "2 \"Health_Battery\" health=0%;40;20 Health: 0% | Remark: Battery Drop/Dead\n",
            "P \"Storage_Health_C\" health=96%;80;70 Health: 96% | Temp: 36C\n",
        );
        let ls = parse_checkmk_agent("kediri", "BCPKDRFAS-ARIK", cmk_local).unwrap();
        assert!(ls.valid());
        assert_eq!(ls.metrics.len(), 5);
        let agent = ls.metrics.iter().find(|m| m.id == "Agent_Status").unwrap();
        assert_eq!(agent.state(), "OK");
        assert_eq!(
            agent.summary.as_deref(),
            Some("Agent: V1.3.8 | Role: Branch Client | Build: 2026")
        );
        let ram = ls.metrics.iter().find(|m| m.id == "RAM_Usage").unwrap();
        assert_eq!(ram.state(), "WARN");
        assert_eq!(ram.value, Some(78.5));
        let bat = ls
            .metrics
            .iter()
            .find(|m| m.id == "Health_Battery")
            .unwrap();
        assert_eq!(bat.state(), "CRIT");
        let ssd = ls
            .metrics
            .iter()
            .find(|m| m.id == "Storage_Health_C")
            .unwrap();
        assert_eq!(ssd.state(), "OK");

        let cached_raw = concat!(
            "<<<check_mk>>>\nHostname: bcpkdrfas-arik\nVersion: 2.5.0p14\n",
            "<<<local:cached(1000,120):sep(0)>>>\n",
            "0 \"Cache_Test\" count=1;5;10 Fresh cached readout\n",
        );
        let fresh = parse_checkmk_agent_at("kediri", "BCPKDRFAS-ARIK", cached_raw, 1050).unwrap();
        assert_eq!(fresh.metrics[0].state(), "OK");
        let stale = parse_checkmk_agent_at("kediri", "BCPKDRFAS-ARIK", cached_raw, 1200).unwrap();
        assert_eq!(stale.metrics[0].state(), "UNKNOWN");
        assert!(stale.metrics[0]
            .summary
            .as_deref()
            .unwrap_or("")
            .contains("[cached expired]"));
        assert!(parse_checkmk_agent_at("kediri", "wrong-host", cached_raw, 1050).is_none());
        assert_eq!(ram.perfdata.as_deref(), Some("ram_pct=78.5%;75;90"));
        let dup_local = concat!(
            "<<<check_mk>>>\nHostname: dup-host\n<<<local>>>\n",
            "0 \"Dup_Svc\" val=1;5;10 first\n",
            "0 \"Dup_Svc\" val=2;5;10 second\n",
        );
        assert!(parse_checkmk_agent_at("kediri", "dup-host", dup_local, 1050).is_none());

        let bms_raw = concat!(
            "<<<check_mk>>>\nVersion: Agen BMS : 1.0.2\nAgentOS: windows\nHostname: ITMDN\n",
            "<<<uptime>>>\n1200\n",
            "<<<local>>>\n",
            "0 \"FAN_Health\" fan_speed=4739rpm;5500;6000 Status: OK | FAN Speed: 4739 rpm\n",
            "0 \"Info_OS\" - OK | OS: Windows 11 Pro\n",
            "<<<win_os:sep(124)>>>\n",
            "ITMDN|Microsoft Windows 11 Pro|10.0.26300|64-bit|0|0|20250101000000.000000+420\n",
            "<<<win_disks:sep(58)>>>\n",
            "Manufacturer: (Standard disk drives)\nModel: KINGSTON SNV2S250G\nSize: 250059350016\nInterfaceType: SCSI\n",
            "<<<win_reg_uninstall:sep(124)>>>\n",
            "7-Zip|Igor Pavlov|C:\\Program Files\\7-Zip|7-Zip|24.08|5120|20260101|1033\n",
        );
        let (bms_snap, bms_inv) =
            parse_checkmk_agent_full("kediri", "ITMDN", bms_raw, 2000).unwrap();
        assert!(bms_snap.valid());
        let fan = bms_snap
            .metrics
            .iter()
            .find(|m| m.id == "FAN_Health")
            .unwrap();
        assert_eq!(fan.unit, Unit::Rpm);
        assert_eq!(fan.value, Some(4739.0));
        let info_os = bms_snap.metrics.iter().find(|m| m.id == "Info_OS").unwrap();
        assert_eq!(info_os.state(), "OK");
        let rich = bms_inv.unwrap();
        assert_eq!(
            rich.pointer("/software/packages/0/name")
                .and_then(Value::as_str),
            Some("7-Zip")
        );
        assert_eq!(
            rich.pointer("/hardware/storage_devices/0/model")
                .and_then(Value::as_str),
            Some("KINGSTON SNV2S250G")
        );
        let mismatch = parse_checkmk_agent_full("kediri", "WRONGHOST", bms_raw, 2000).unwrap_err();
        assert!(mismatch.contains("Hostname agent berbeda"));
        let (pull_ok, _) =
            parse_checkmk_agent_pull("madiun", "BCPMDN-HCDANIAR", bms_raw, 2000).unwrap();
        assert_eq!(
            pull_ok
                .inventory
                .as_ref()
                .and_then(|v| v.pointer("/software/reported_hostname"))
                .and_then(Value::as_str),
            Some("ITMDN")
        );
    }
}
