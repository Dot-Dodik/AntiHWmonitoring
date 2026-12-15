//! Native PostgreSQL historical Excel (.xlsx) and analytics exporter for RustMon.

use super::*;
use crate::xlsx::{
    build_xlsx_bytes, col_index_to_letter, CellVal, ChartSeriesRef, NativeLineChartSpec, Worksheet,
};
use axum::http::header;
use axum::response::IntoResponse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const CHART_PALETTE: [&str; 10] = [
    "10B981", "3B82F6", "F59E0B", "EF4444", "A855F7", "06B6D4", "EC4899", "84CC16", "F97316",
    "14B8A6",
];

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct CompareQuery {
    host: String,
    services: String,
    primary: Option<String>,
    start: Option<i64>,
    end: Option<i64>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct DownloadQuery {
    format: String,
    scope: String,
    host: String,
    host_regex: String,
    exact_service: String,
    service_filter: String,
    services: String,
    rrd: Option<String>,
    start: Option<i64>,
    end: Option<i64>,
}

struct ExportFilter {
    exact_host: String,
    host_filter: String,
    exact_service: String,
    service_filter: String,
    selected_services: Vec<String>,
    start: i64,
    end: i64,
}

impl ExportFilter {
    fn matches_host(&self, site: &str, host: &str) -> bool {
        let scoped = format!("{site}/{host}");
        if !self.exact_host.is_empty() {
            if self.exact_host.contains('/') {
                return scoped.eq_ignore_ascii_case(&self.exact_host);
            }
            return host.eq_ignore_ascii_case(&self.exact_host);
        }
        if !self.host_filter.is_empty() {
            let needle = self.host_filter.trim_matches('*').to_ascii_lowercase();
            return host.to_ascii_lowercase().contains(&needle)
                || scoped.to_ascii_lowercase().contains(&needle);
        }
        true
    }

    fn matches_service(&self, service: &str) -> bool {
        if !self.selected_services.is_empty() {
            return self
                .selected_services
                .iter()
                .any(|s| service.eq_ignore_ascii_case(s));
        }
        if !self.exact_service.is_empty() {
            return service.eq_ignore_ascii_case(&self.exact_service);
        }
        if !self.service_filter.is_empty() {
            let needle = self.service_filter.trim_matches('*').to_ascii_lowercase();
            return service.to_ascii_lowercase().contains(&needle);
        }
        true
    }
}

pub async fn page() -> impl IntoResponse {
    (
        [
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            ("cache-control", "no-store"),
        ],
        Html(include_str!("../web/export.html")),
    )
}

fn clamp_range(start: Option<i64>, end: Option<i64>, default_window: i64) -> (i64, i64) {
    let now = rustmon::now_unix();
    let e = end.unwrap_or(now).clamp(60, now + 300);
    let max_span = 130_000_000i64;
    let s = start
        .unwrap_or(e - default_window)
        .clamp((e - max_span).max(0), e - 60);
    (s, e)
}

fn display_host_name(site: &str, host: &str, dup_hosts: &HashSet<String>) -> String {
    if dup_hosts.contains(host) {
        format!("{site}/{host}")
    } else {
        host.to_string()
    }
}

fn split_service_list(raw: &str) -> Vec<String> {
    let sep = if raw.contains("||") { "||" } else { "," };
    raw.split(sep)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn unit_display(unit: &str) -> &str {
    match unit {
        "percent" => "%",
        "dbm" => "dBm",
        _ => unit,
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn human_duration_label(sec: i64) -> String {
    if sec < 3600 {
        format!("Total {} menit", (sec / 60).max(1))
    } else if sec < 86_400 {
        format!("Total {} jam", sec / 3600)
    } else {
        format!("Total {} hari", sec / 86_400)
    }
}

fn sanitize_slug(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(36)
        .collect();
    out.trim_matches('_').to_string()
}

fn state_style(state: &str) -> u32 {
    match state {
        "OK" | "UP" => 2,
        "CRIT" | "DOWN" => 4,
        _ => 3,
    }
}

fn append_sheet_to_csv(csv: &mut String, sh: &Worksheet, sep: char) {
    let sep_s = sep.to_string();
    for row in &sh.rows {
        let cells: Vec<String> = row
            .iter()
            .map(|c| match c {
                CellVal::Empty => String::new(),
                CellVal::Text(s) | CellVal::StyledText(s, _) => rustmon::csv_cell(s, sep),
                CellVal::Num(n) | CellVal::StyledNum(n, _) => {
                    let s = format!("{n:.3}");
                    s.trim_end_matches('0').trim_end_matches('.').to_string()
                }
            })
            .collect();
        csv.push_str(&cells.join(&sep_s));
        csv.push_str("\r\n");
    }
}

pub async fn catalog(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let rows = a
        .db()
        .query(
            "SELECT h.site, h.host, h.alias, h.mode,
                    (h.last_seen IS NOT NULL AND h.last_seen >= now() - interval '180 seconds') AS up,
                    c.service, c.state, c.unit
             FROM monitored_hosts h
             LEFT JOIN checks c ON c.site = h.site AND c.host = h.host AND c.decision = 'active'
             WHERE h.status = 'enabled'
             ORDER BY h.site, h.host, c.service",
            &[],
        )
        .await
        .map_err(db_err)?;

    let mut seen_names: HashMap<String, String> = HashMap::new();
    let mut dup_hosts: HashSet<String> = HashSet::new();
    for row in &rows {
        let site: &str = row.get(0);
        let host: &str = row.get(1);
        if let Some(prev_site) = seen_names.get(host) {
            if prev_site != site {
                dup_hosts.insert(host.to_string());
            }
        } else {
            seen_names.insert(host.to_string(), site.to_string());
        }
    }

    struct HostAgg {
        name: String,
        alias: String,
        site: String,
        mode: String,
        up: bool,
        ok: u32,
        warn: u32,
        crit: u32,
    }

    let mut hosts_map: BTreeMap<(String, String), HostAgg> = BTreeMap::new();
    let mut services_json = Vec::new();
    for row in rows {
        let site: String = row.get(0);
        let host: String = row.get(1);
        let alias: String = row.get(2);
        let mode: String = row.get(3);
        let up: bool = row.get(4);
        let disp = display_host_name(&site, &host, &dup_hosts);
        let entry = hosts_map
            .entry((site.clone(), host.clone()))
            .or_insert_with(|| HostAgg {
                name: disp.clone(),
                alias,
                site: site.clone(),
                mode: mode.clone(),
                up,
                ok: 0,
                warn: 0,
                crit: 0,
            });
        let svc: Option<String> = row.get(5);
        let st: Option<String> = row.get(6);
        let unit: Option<String> = row.get(7);
        if let (Some(desc), Some(state)) = (svc, st) {
            match state.as_str() {
                "OK" => entry.ok += 1,
                "WARN" => entry.warn += 1,
                "CRIT" => entry.crit += 1,
                _ => {}
            }
            services_json.push(serde_json::json!({
                "host": disp,
                "desc": desc,
                "state": state,
                "unit": unit_display(unit.as_deref().unwrap_or("%")),
            }));
        }
    }

    let hosts_json: Vec<Value> = hosts_map
        .into_values()
        .map(|h| {
            serde_json::json!({
                "name": h.name,
                "alias": h.alias,
                "address": format!("site: {} ({})", h.site, h.mode),
                "site": h.site,
                "state": if h.up { "UP" } else { "DOWN" },
                "ok": h.ok,
                "warn": h.warn,
                "crit": h.crit,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "hosts": hosts_json,
        "services": services_json,
    })))
}

pub async fn compare(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(q): Query<CompareQuery>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let (start, end) = clamp_range(q.start, q.end, 21_600);
    let step_sec = ((end - start) / 200).max(15);
    let primary_only = q.primary.as_deref() != Some("0");
    let filter = ExportFilter {
        exact_host: q.host.trim().to_string(),
        host_filter: String::new(),
        exact_service: String::new(),
        service_filter: String::new(),
        selected_services: split_service_list(&q.services),
        start,
        end,
    };

    let rows = a
        .db()
        .query(
            "SELECT h.site, h.host, c.service, c.unit,
                    (floor(extract(epoch FROM s.ts)::double precision / $3::bigint::double precision)::bigint * $3::bigint) AS bucket,
                    avg(s.value)::double precision AS avg_val,
                    max(s.value)::double precision AS peak_val,
                    count(*) FILTER (WHERE s.state IN ('CRIT','UNKNOWN'))::bigint AS bad_cnt,
                    count(*)::bigint AS total_cnt
             FROM samples s
             JOIN checks c ON c.id = s.check_id
             JOIN monitored_hosts h ON h.site = c.site AND h.host = c.host
             WHERE h.status = 'enabled' AND c.decision = 'active'
               AND s.ts >= to_timestamp($1) AND s.ts <= to_timestamp($2)
             GROUP BY h.site, h.host, c.service, c.unit, bucket
             ORDER BY bucket ASC, h.site, h.host, c.service",
            &[&(start as f64), &(end as f64), &step_sec],
        )
        .await
        .map_err(db_err)?;

    let mut site_pairs: HashMap<String, HashSet<String>> = HashMap::new();
    for row in &rows {
        let site: String = row.get(0);
        let host: String = row.get(1);
        site_pairs.entry(host).or_default().insert(site);
    }
    let dup_hosts: HashSet<String> = site_pairs
        .into_iter()
        .filter(|(_, sites)| sites.len() > 1)
        .map(|(h, _)| h)
        .collect();

    #[derive(Default)]
    struct SeriesAcc {
        host_disp: String,
        service: String,
        unit: String,
        val_points: HashMap<i64, f64>,
        loss_points: HashMap<i64, f64>,
    }

    let mut ts_set: BTreeSet<i64> = BTreeSet::new();
    let mut series_map: BTreeMap<(String, String), SeriesAcc> = BTreeMap::new();
    let mut loss_events: Vec<Value> = Vec::new();

    for row in rows {
        let site: String = row.get(0);
        let host: String = row.get(1);
        let service: String = row.get(2);
        if !filter.matches_host(&site, &host) || !filter.matches_service(&service) {
            continue;
        }
        if primary_only {
            let sl = service.to_ascii_lowercase();
            if sl.contains("rtmin") || sl.contains("rtmax") {
                continue;
            }
        }
        let unit_raw: String = row.get(3);
        let bucket: i64 = row.get(4);
        let avg_val: Option<f64> = row.get(5);
        let peak_val: Option<f64> = row.get(6);
        let bad_cnt: i64 = row.get(7);
        let total_cnt: i64 = row.get(8);
        let disp = display_host_name(&site, &host, &dup_hosts);

        ts_set.insert(bucket);
        let acc = series_map
            .entry((disp.clone(), service.clone()))
            .or_insert_with(|| SeriesAcc {
                host_disp: disp.clone(),
                service: service.clone(),
                unit: unit_display(&unit_raw).to_string(),
                val_points: HashMap::new(),
                loss_points: HashMap::new(),
            });

        if let Some(v) = avg_val {
            let normalized = if unit_raw == "s" { v * 1000.0 } else { v };
            acc.val_points.insert(bucket, round3(normalized));
        }

        let loss_pct = if service.to_ascii_lowercase().contains("loss") {
            avg_val.unwrap_or(0.0).clamp(0.0, 100.0)
        } else if total_cnt > 0 {
            (bad_cnt as f64 / total_cnt as f64) * 100.0
        } else {
            0.0
        };
        acc.loss_points.insert(bucket, round2(loss_pct));

        if loss_pct > 0.0 && loss_events.len() < 500 {
            let peak_loss = if service.to_ascii_lowercase().contains("loss") {
                peak_val.unwrap_or(loss_pct)
            } else {
                loss_pct
            };
            let sev = if peak_loss >= 50.0 { "CRIT" } else { "WARN" };
            loss_events.push(serde_json::json!({
                "time": rustmon::format_ts_hm(bucket, 7),
                "host": disp,
                "series": service,
                "avg": round2(loss_pct),
                "peak": round2(peak_loss),
                "severity": sev,
            }));
        }
    }

    let timestamps: Vec<i64> = ts_set.into_iter().collect();
    let ts_labels: Vec<String> = timestamps
        .iter()
        .map(|&t| rustmon::format_ts_hm(t, 7))
        .collect();

    let mut series_out = Vec::new();
    for acc in series_map.into_values().take(12) {
        let mut vals = Vec::with_capacity(timestamps.len());
        let mut numeric = Vec::new();
        for &t in &timestamps {
            if let Some(&v) = acc.val_points.get(&t) {
                vals.push(Some(v));
                numeric.push(v);
            } else {
                vals.push(None);
            }
        }
        if !numeric.is_empty() {
            let min = numeric.iter().copied().fold(f64::INFINITY, f64::min);
            let max = numeric.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let avg = numeric.iter().sum::<f64>() / numeric.len() as f64;
            let last = *numeric.last().unwrap_or(&0.0);
            let val_unit = if acc.unit == "s" {
                "ms"
            } else {
                acc.unit.as_str()
            };
            series_out.push(serde_json::json!({
                "name": format!("{} - {}", acc.host_disp, acc.service),
                "kind": "latency",
                "unit": val_unit,
                "min": round2(min),
                "avg": round2(avg),
                "max": round2(max),
                "last": round2(last),
                "values": vals,
            }));
        }

        let mut loss_vals = Vec::with_capacity(timestamps.len());
        let mut loss_nums = Vec::new();
        for &t in &timestamps {
            if let Some(&v) = acc.loss_points.get(&t) {
                loss_vals.push(Some(v));
                loss_nums.push(v);
            } else {
                loss_vals.push(None);
            }
        }
        if !loss_nums.is_empty() {
            let min = loss_nums.iter().copied().fold(f64::INFINITY, f64::min);
            let max = loss_nums.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let avg = loss_nums.iter().sum::<f64>() / loss_nums.len() as f64;
            let last = *loss_nums.last().unwrap_or(&0.0);
            series_out.push(serde_json::json!({
                "name": format!("{} - {} (Gangguan)", acc.host_disp, acc.service),
                "kind": "loss",
                "unit": "%",
                "min": round2(min),
                "avg": round2(avg),
                "max": round2(max),
                "last": round2(last),
                "values": loss_vals,
            }));
        }
    }

    Ok(Json(serde_json::json!({
        "timestamps": ts_labels,
        "series": series_out,
        "lossEvents": loss_events,
    })))
}

struct TimeSeriesBundle {
    stats_rows: Vec<Vec<CellVal>>,
    matrix_rows: Vec<Vec<CellVal>>,
    disruption_rows: Vec<Vec<CellVal>>,
    charts: Vec<NativeLineChartSpec>,
    series_count: usize,
    sample_buckets: usize,
}

async fn query_live_rows(
    db: &tokio_postgres::Client,
    f: &ExportFilter,
    dup_hosts: &HashSet<String>,
) -> Result<Vec<Vec<CellVal>>> {
    let rows = db
        .query(
            "SELECT h.site, h.host, c.service, c.state, c.value, c.unit,
                    extract(epoch FROM c.seen)::bigint AS seen_s, c.ack
             FROM checks c
             JOIN monitored_hosts h ON h.site = c.site AND h.host = c.host
             WHERE h.status = 'enabled' AND c.decision = 'active'
             ORDER BY CASE c.state WHEN 'CRIT' THEN 0 WHEN 'UNKNOWN' THEN 1 WHEN 'WARN' THEN 2 ELSE 3 END,
                      h.site, h.host, c.service",
            &[],
        )
        .await
        .map_err(db_err)?;

    let mut out = Vec::new();
    for r in rows {
        let site: String = r.get(0);
        let host: String = r.get(1);
        let service: String = r.get(2);
        if !f.matches_host(&site, &host) || !f.matches_service(&service) {
            continue;
        }
        let state: String = r.get(3);
        let val: Option<f64> = r.get(4);
        let unit: String = r.get(5);
        let seen_s: i64 = r.get(6);
        let ack: String = r.get(7);
        out.push(vec![
            CellVal::Text(display_host_name(&site, &host, dup_hosts)),
            CellVal::Text(site),
            CellVal::Text(service),
            CellVal::StyledText(state.clone(), state_style(&state)),
            val.map(|v| CellVal::Num(round3(v)))
                .unwrap_or(CellVal::Empty),
            CellVal::Text(unit_display(&unit).to_string()),
            CellVal::Text(rustmon::format_ts_hms(seen_s, 7)),
            CellVal::Text(if ack.is_empty() { "-".into() } else { ack }),
        ]);
    }
    Ok(out)
}

async fn query_sla_rows(
    db: &tokio_postgres::Client,
    f: &ExportFilter,
    dup_hosts: &HashSet<String>,
) -> Result<(Vec<Vec<CellVal>>, Vec<Vec<CellVal>>)> {
    let rows = db
        .query(
            "SELECT h.site, h.host, c.service,
                    count(*) FILTER (WHERE s.state='OK')::bigint AS ok_cnt,
                    count(*) FILTER (WHERE s.state='WARN')::bigint AS warn_cnt,
                    count(*) FILTER (WHERE s.state='CRIT')::bigint AS crit_cnt,
                    count(*) FILTER (WHERE s.state='UNKNOWN')::bigint AS unk_cnt,
                    avg(s.value)::double precision AS avg_val,
                    max(s.value)::double precision AS peak_val
             FROM samples s
             JOIN checks c ON c.id = s.check_id
             JOIN monitored_hosts h ON h.site = c.site AND h.host = c.host
             WHERE h.status = 'enabled' AND c.decision = 'active'
               AND s.ts >= to_timestamp($1) AND s.ts <= to_timestamp($2)
               AND s.state IS NOT NULL
             GROUP BY h.site, h.host, c.service
             ORDER BY h.site, h.host, c.service",
            &[&(f.start as f64), &(f.end as f64)],
        )
        .await
        .map_err(db_err)?;

    struct HostCounts {
        ok: i64,
        warn: i64,
        crit: i64,
        unk: i64,
    }
    let mut host_totals: BTreeMap<String, HostCounts> = BTreeMap::new();
    let mut svc_rows: Vec<(f64, Vec<CellVal>)> = Vec::new();

    for r in rows {
        let site: String = r.get(0);
        let host: String = r.get(1);
        let service: String = r.get(2);
        if !f.matches_host(&site, &host) || !f.matches_service(&service) {
            continue;
        }
        let ok: i64 = r.get(3);
        let warn: i64 = r.get(4);
        let crit: i64 = r.get(5);
        let unk: i64 = r.get(6);
        let total = ok + warn + crit + unk;
        if total == 0 {
            continue;
        }
        let disp = display_host_name(&site, &host, dup_hosts);
        let h_entry = host_totals.entry(disp.clone()).or_insert(HostCounts {
            ok: 0,
            warn: 0,
            crit: 0,
            unk: 0,
        });
        h_entry.ok += ok;
        h_entry.warn += warn;
        h_entry.crit += crit;
        h_entry.unk += unk;

        let measured = ok + warn + crit;
        let avail_pct = if measured > 0 {
            round3(((ok + warn) as f64 / measured as f64) * 100.0)
        } else {
            0.0
        };
        let ok_pct = round2((ok as f64 / total as f64) * 100.0);
        let warn_pct = round2((warn as f64 / total as f64) * 100.0);
        let crit_pct = round2((crit as f64 / total as f64) * 100.0);
        let unk_pct = round2((unk as f64 / total as f64) * 100.0);
        let avg_val: Option<f64> = r.get(7);
        let peak_val: Option<f64> = r.get(8);
        let st = if avail_pct >= 99.0 {
            2
        } else if avail_pct >= 95.0 {
            3
        } else {
            4
        };
        svc_rows.push((
            avail_pct,
            vec![
                CellVal::Text(disp),
                CellVal::Text(service),
                CellVal::StyledNum(avail_pct, st),
                CellVal::Num(ok_pct),
                if warn_pct > 0.0 {
                    CellVal::StyledNum(warn_pct, 3)
                } else {
                    CellVal::Num(0.0)
                },
                if crit_pct > 0.0 {
                    CellVal::StyledNum(crit_pct, 4)
                } else {
                    CellVal::Num(0.0)
                },
                CellVal::Num(unk_pct),
                avg_val
                    .map(|v| CellVal::Num(round2(v)))
                    .unwrap_or(CellVal::Empty),
                peak_val
                    .map(|v| CellVal::Num(round2(v)))
                    .unwrap_or(CellVal::Empty),
            ],
        ));
    }
    svc_rows.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));

    let mut host_rows: Vec<(f64, Vec<CellVal>)> = Vec::new();
    for (disp, hc) in host_totals {
        let total = hc.ok + hc.warn + hc.crit + hc.unk;
        let measured = hc.ok + hc.warn + hc.crit;
        if total == 0 {
            continue;
        }
        let avail = if measured > 0 {
            round3(((hc.ok + hc.warn) as f64 / measured as f64) * 100.0)
        } else {
            0.0
        };
        let crit_pct = if measured > 0 {
            round3((hc.crit as f64 / measured as f64) * 100.0)
        } else {
            0.0
        };
        let unk_pct = round3((hc.unk as f64 / total as f64) * 100.0);
        let st = if avail >= 99.5 {
            2
        } else if avail >= 98.0 {
            3
        } else {
            4
        };
        host_rows.push((
            avail,
            vec![
                CellVal::Text(disp),
                CellVal::StyledNum(avail, st),
                if crit_pct > 0.0 {
                    CellVal::StyledNum(crit_pct, 4)
                } else {
                    CellVal::Num(0.0)
                },
                CellVal::Num(unk_pct),
                CellVal::Num((hc.ok + hc.warn) as f64),
                CellVal::Num(hc.crit as f64),
                CellVal::Num(total as f64),
            ],
        ));
    }
    host_rows.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));

    Ok((
        host_rows.into_iter().map(|(_, r)| r).collect(),
        svc_rows.into_iter().map(|(_, r)| r).collect(),
    ))
}

async fn query_alert_rows(
    db: &tokio_postgres::Client,
    f: &ExportFilter,
    dup_hosts: &HashSet<String>,
) -> Result<Vec<Vec<CellVal>>> {
    let rows = db
        .query(
            "SELECT extract(epoch FROM e.ts)::bigint AS ts_s, c.site, c.host, c.service, e.state, e.note
             FROM events e
             JOIN checks c ON c.id = e.check_id
             JOIN monitored_hosts h ON h.site = c.site AND h.host = c.host
             WHERE h.status = 'enabled' AND c.decision = 'active'
               AND e.ts >= to_timestamp($1) AND e.ts <= to_timestamp($2)
             ORDER BY e.id DESC
             LIMIT 2000",
            &[&(f.start as f64), &(f.end as f64)],
        )
        .await
        .map_err(db_err)?;

    let mut out = Vec::new();
    for r in rows {
        let ts_s: i64 = r.get(0);
        let site: String = r.get(1);
        let host: String = r.get(2);
        let service: String = r.get(3);
        if !f.matches_host(&site, &host) || !f.matches_service(&service) {
            continue;
        }
        let state: String = r.get(4);
        let note: String = r.get(5);
        out.push(vec![
            CellVal::Text(rustmon::format_ts_hms(ts_s, 7)),
            CellVal::Text(display_host_name(&site, &host, dup_hosts)),
            CellVal::Text(service),
            CellVal::StyledText(state.clone(), state_style(&state)),
            CellVal::Text(note),
        ]);
    }
    Ok(out)
}

async fn query_timeseries_bundle(
    db: &tokio_postgres::Client,
    f: &ExportFilter,
    dup_hosts: &HashSet<String>,
) -> Result<TimeSeriesBundle> {
    let stat_rows_raw = db
        .query(
            "SELECT h.site, h.host, c.service, c.unit,
                    min(s.value)::double precision AS min_v,
                    avg(s.value)::double precision AS avg_v,
                    percentile_cont(0.95) WITHIN GROUP (ORDER BY s.value)::double precision AS p95_v,
                    max(s.value)::double precision AS max_v,
                    count(s.value)::bigint AS cnt
             FROM samples s
             JOIN checks c ON c.id = s.check_id
             JOIN monitored_hosts h ON h.site = c.site AND h.host = c.host
             WHERE h.status = 'enabled' AND c.decision = 'active'
               AND s.value IS NOT NULL
               AND s.ts >= to_timestamp($1) AND s.ts <= to_timestamp($2)
             GROUP BY h.site, h.host, c.service, c.unit
             ORDER BY h.site, h.host, c.service",
            &[&(f.start as f64), &(f.end as f64)],
        )
        .await
        .map_err(db_err)?;

    let mut stats_rows = Vec::new();
    for r in stat_rows_raw {
        let site: String = r.get(0);
        let host: String = r.get(1);
        let service: String = r.get(2);
        if !f.matches_host(&site, &host) || !f.matches_service(&service) {
            continue;
        }
        let unit: String = r.get(3);
        let min_v: Option<f64> = r.get(4);
        let avg_v: Option<f64> = r.get(5);
        let p95_v: Option<f64> = r.get(6);
        let max_v: Option<f64> = r.get(7);
        let cnt: i64 = r.get(8);
        stats_rows.push(vec![
            CellVal::Text(display_host_name(&site, &host, dup_hosts)),
            CellVal::Text(service),
            CellVal::Text(unit_display(&unit).to_string()),
            min_v
                .map(|v| CellVal::Num(round3(v)))
                .unwrap_or(CellVal::Empty),
            avg_v
                .map(|v| CellVal::Num(round3(v)))
                .unwrap_or(CellVal::Empty),
            p95_v
                .map(|v| CellVal::Num(round3(v)))
                .unwrap_or(CellVal::Empty),
            max_v
                .map(|v| CellVal::Num(round3(v)))
                .unwrap_or(CellVal::Empty),
            CellVal::Num(cnt as f64),
        ]);
    }

    let step_sec = ((f.end - f.start) / 180).max(15);
    let bucket_rows_raw = db
        .query(
            "SELECT h.site, h.host, c.service, c.unit,
                    (floor(extract(epoch FROM s.ts)::double precision / $3::bigint::double precision)::bigint * $3::bigint) AS bucket,
                    avg(s.value)::double precision AS avg_v,
                    count(*) FILTER (WHERE s.state IN ('CRIT','UNKNOWN'))::bigint AS bad_cnt,
                    count(*)::bigint AS total_cnt
             FROM samples s
             JOIN checks c ON c.id = s.check_id
             JOIN monitored_hosts h ON h.site = c.site AND h.host = c.host
             WHERE h.status = 'enabled' AND c.decision = 'active'
               AND s.ts >= to_timestamp($1) AND s.ts <= to_timestamp($2)
             GROUP BY h.site, h.host, c.service, c.unit, bucket
             ORDER BY bucket ASC, h.site, h.host, c.service",
            &[&(f.start as f64), &(f.end as f64), &step_sec],
        )
        .await
        .map_err(db_err)?;

    let mut ts_set: BTreeSet<i64> = BTreeSet::new();
    let mut series_data: BTreeMap<String, HashMap<i64, f64>> = BTreeMap::new();
    let mut disruption_rows = Vec::new();

    for r in bucket_rows_raw {
        let site: String = r.get(0);
        let host: String = r.get(1);
        let service: String = r.get(2);
        if !f.matches_host(&site, &host) || !f.matches_service(&service) {
            continue;
        }
        let unit: String = r.get(3);
        let bucket: i64 = r.get(4);
        let avg_v: Option<f64> = r.get(5);
        let bad_cnt: i64 = r.get(6);
        let total_cnt: i64 = r.get(7);
        let disp = display_host_name(&site, &host, dup_hosts);
        let col_title = format!("{disp} | {service} ({})", unit_display(&unit));

        if let Some(v) = avg_v {
            ts_set.insert(bucket);
            series_data
                .entry(col_title.clone())
                .or_default()
                .insert(bucket, round3(v));
        }

        if bad_cnt > 0 && total_cnt > 0 && disruption_rows.len() < 1000 {
            let pct = round2((bad_cnt as f64 / total_cnt as f64) * 100.0);
            let sev = if pct >= 50.0 { "CRIT" } else { "WARN" };
            disruption_rows.push(vec![
                CellVal::Text(rustmon::format_ts_hm(bucket, 7)),
                CellVal::Text(disp),
                CellVal::Text(service),
                CellVal::StyledNum(pct, if pct >= 50.0 { 4 } else { 3 }),
                avg_v
                    .map(|v| CellVal::Num(round2(v)))
                    .unwrap_or(CellVal::Empty),
                CellVal::StyledText(sev.into(), state_style(sev)),
            ]);
        }
    }

    let timestamps: Vec<i64> = ts_set.into_iter().collect();
    let cols: Vec<(String, HashMap<i64, f64>)> = series_data.into_iter().take(16).collect();
    let mut matrix_rows = Vec::new();

    if !timestamps.is_empty() && !cols.is_empty() {
        let mut hdr = vec![CellVal::StyledText("Waktu".into(), 1)];
        for (title, _) in &cols {
            hdr.push(CellVal::StyledText(title.clone(), 1));
        }
        matrix_rows.push(hdr);

        for &ts in &timestamps {
            let mut row = vec![CellVal::Text(rustmon::format_ts_hm(ts, 7))];
            for (_, map) in &cols {
                row.push(
                    map.get(&ts)
                        .map(|&v| CellVal::Num(v))
                        .unwrap_or(CellVal::Empty),
                );
            }
            matrix_rows.push(row);
        }
    }

    let mut charts = Vec::new();
    if matrix_rows.len() > 1 {
        let row_end = matrix_rows.len();
        for (chunk_idx, chunk) in cols.chunks(4).take(8).enumerate() {
            let start_col = 1 + chunk_idx * 4;
            let refs: Vec<ChartSeriesRef> = chunk
                .iter()
                .enumerate()
                .map(|(j, (title, _))| ChartSeriesRef {
                    title: title.clone(),
                    sheet_name: "Data Time-Series".into(),
                    col_letter: col_index_to_letter(start_col + j),
                    row_start: 2,
                    row_end,
                    color_hex: CHART_PALETTE[(start_col + j - 1) % CHART_PALETTE.len()].into(),
                })
                .collect();
            charts.push(NativeLineChartSpec {
                chart_title: format!("Tren Metrik Historis {}", chunk_idx + 1),
                category_sheet: "Data Time-Series".into(),
                category_col: "A".into(),
                row_start: 2,
                row_end,
                series: refs,
            });
        }
    }

    Ok(TimeSeriesBundle {
        stats_rows,
        matrix_rows,
        disruption_rows,
        charts,
        series_count: cols.len(),
        sample_buckets: timestamps.len(),
    })
}

pub async fn download(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(q): Query<DownloadQuery>,
) -> Result<impl IntoResponse> {
    user.require(Role::Viewer)?;
    let (start, end) = clamp_range(q.start, q.end, 30 * 86_400);
    let exact_host = q.host.trim().to_string();
    let host_filter = if exact_host.is_empty() {
        q.host_regex.trim().to_string()
    } else {
        String::new()
    };
    let exact_service = q.exact_service.trim().to_string();
    let service_filter = if exact_service.is_empty() {
        q.service_filter.trim().to_string()
    } else {
        String::new()
    };
    let f = ExportFilter {
        exact_host,
        host_filter,
        exact_service,
        service_filter,
        selected_services: split_service_list(&q.services),
        start,
        end,
    };
    let scope = match q.scope.trim() {
        "" => "full",
        other => other,
    };
    let include_rrd = q.rrd.as_deref() != Some("0");
    let fmt = if q.format.eq_ignore_ascii_case("csv") {
        "csv"
    } else {
        "xlsx"
    };

    let host_pairs = a
        .db()
        .query(
            "SELECT site, host FROM monitored_hosts WHERE status = 'enabled'",
            &[],
        )
        .await
        .map_err(db_err)?;
    let mut site_set_by_host: HashMap<String, HashSet<String>> = HashMap::new();
    for r in &host_pairs {
        let site: String = r.get(0);
        let host: String = r.get(1);
        site_set_by_host.entry(host).or_default().insert(site);
    }
    let dup_hosts: HashSet<String> = site_set_by_host
        .into_iter()
        .filter(|(_, s)| s.len() > 1)
        .map(|(h, _)| h)
        .collect();

    let need_live = matches!(scope, "full" | "live");
    let need_sla = matches!(scope, "full" | "host_sla" | "service_sla");
    let need_alerts = matches!(scope, "full" | "alerts");
    let need_ts =
        include_rrd || matches!(scope, "full" | "rrd_stats" | "rrd_series" | "rrd_matrix");

    let live_rows = if need_live {
        query_live_rows(a.db(), &f, &dup_hosts).await?
    } else {
        Vec::new()
    };
    let (host_sla_rows, svc_sla_rows) = if need_sla {
        query_sla_rows(a.db(), &f, &dup_hosts).await?
    } else {
        (Vec::new(), Vec::new())
    };
    let alert_rows = if need_alerts {
        query_alert_rows(a.db(), &f, &dup_hosts).await?
    } else {
        Vec::new()
    };
    let ts_bundle = if need_ts {
        query_timeseries_bundle(a.db(), &f, &dup_hosts).await?
    } else {
        TimeSeriesBundle {
            stats_rows: Vec::new(),
            matrix_rows: Vec::new(),
            disruption_rows: Vec::new(),
            charts: Vec::new(),
            series_count: 0,
            sample_buckets: 0,
        }
    };

    let mut sheets: Vec<Worksheet> = Vec::new();
    if scope == "full" {
        sheets.push(Worksheet {
            name: "Ringkasan Eksekutif".into(),
            rows: vec![
                vec![
                    CellVal::StyledText("Parameter Laporan".into(), 1),
                    CellVal::StyledText("Nilai".into(), 1),
                ],
                vec![
                    CellVal::Text("Engine".into()),
                    CellVal::Text("RustMon Native Exporter (PostgreSQL + OOXML)".into()),
                ],
                vec![
                    CellVal::Text("Periode Awal".into()),
                    CellVal::Text(rustmon::format_ts_hm(f.start, 7)),
                ],
                vec![
                    CellVal::Text("Periode Akhir".into()),
                    CellVal::Text(rustmon::format_ts_hm(f.end, 7)),
                ],
                vec![
                    CellVal::Text("Rentang Waktu".into()),
                    CellVal::Text(human_duration_label(f.end - f.start)),
                ],
                vec![
                    CellVal::Text("Filter Host".into()),
                    CellVal::Text(if f.exact_host.is_empty() {
                        if f.host_filter.is_empty() {
                            "Semua Host".into()
                        } else {
                            f.host_filter.clone()
                        }
                    } else {
                        f.exact_host.clone()
                    }),
                ],
                vec![
                    CellVal::Text("Total Service Live".into()),
                    CellVal::Num(live_rows.len() as f64),
                ],
                vec![
                    CellVal::Text("Total Event Alert".into()),
                    CellVal::Num(alert_rows.len() as f64),
                ],
                vec![
                    CellVal::Text("Seri Time-Series".into()),
                    CellVal::Num(ts_bundle.series_count as f64),
                ],
                vec![
                    CellVal::Text("Bucket Waktu Sampel".into()),
                    CellVal::Num(ts_bundle.sample_buckets as f64),
                ],
            ],
        });
    }

    if need_live {
        let mut rows = vec![vec![
            CellVal::StyledText("Host".into(), 1),
            CellVal::StyledText("Site".into(), 1),
            CellVal::StyledText("Service".into(), 1),
            CellVal::StyledText("Status".into(), 1),
            CellVal::StyledText("Nilai Terakhir".into(), 1),
            CellVal::StyledText("Unit".into(), 1),
            CellVal::StyledText("Terakhir Diperiksa".into(), 1),
            CellVal::StyledText("Catatan ACK".into(), 1),
        ]];
        rows.extend(live_rows);
        sheets.push(Worksheet {
            name: "Status Service Live".into(),
            rows,
        });
    }

    if matches!(scope, "full" | "host_sla") {
        let mut rows = vec![vec![
            CellVal::StyledText("Host".into(), 1),
            CellVal::StyledText("Availability (%)".into(), 1),
            CellVal::StyledText("Gangguan (%)".into(), 1),
            CellVal::StyledText("Unknown (%)".into(), 1),
            CellVal::StyledText("Sampel UP".into(), 1),
            CellVal::StyledText("Sampel CRIT".into(), 1),
            CellVal::StyledText("Total Sampel".into(), 1),
        ]];
        rows.extend(host_sla_rows);
        sheets.push(Worksheet {
            name: "SLA Host".into(),
            rows,
        });
    }

    if matches!(scope, "full" | "service_sla") {
        let mut rows = vec![vec![
            CellVal::StyledText("Host".into(), 1),
            CellVal::StyledText("Service".into(), 1),
            CellVal::StyledText("Availability (%)".into(), 1),
            CellVal::StyledText("OK (%)".into(), 1),
            CellVal::StyledText("WARN (%)".into(), 1),
            CellVal::StyledText("CRIT (%)".into(), 1),
            CellVal::StyledText("UNKNOWN (%)".into(), 1),
            CellVal::StyledText("Rata-rata".into(), 1),
            CellVal::StyledText("Peak".into(), 1),
        ]];
        rows.extend(svc_sla_rows);
        sheets.push(Worksheet {
            name: "SLA Service".into(),
            rows,
        });
    }

    if need_alerts {
        let mut rows = vec![vec![
            CellVal::StyledText("Waktu".into(), 1),
            CellVal::StyledText("Host".into(), 1),
            CellVal::StyledText("Service".into(), 1),
            CellVal::StyledText("Status".into(), 1),
            CellVal::StyledText("Catatan".into(), 1),
        ]];
        rows.extend(alert_rows);
        sheets.push(Worksheet {
            name: "Log Historis Alert".into(),
            rows,
        });
    }

    if need_ts && matches!(scope, "full" | "rrd_stats") {
        let mut rows = vec![vec![
            CellVal::StyledText("Host".into(), 1),
            CellVal::StyledText("Service".into(), 1),
            CellVal::StyledText("Unit".into(), 1),
            CellVal::StyledText("Min".into(), 1),
            CellVal::StyledText("Avg".into(), 1),
            CellVal::StyledText("P95".into(), 1),
            CellVal::StyledText("Max".into(), 1),
            CellVal::StyledText("Sampel".into(), 1),
        ]];
        rows.extend(ts_bundle.stats_rows);
        sheets.push(Worksheet {
            name: "Statistik Metrik".into(),
            rows,
        });
    }

    if ((include_rrd && scope != "live") || matches!(scope, "rrd_series" | "rrd_matrix"))
        && !ts_bundle.matrix_rows.is_empty()
    {
        sheets.push(Worksheet {
            name: "Data Time-Series".into(),
            rows: ts_bundle.matrix_rows,
        });
    }

    if need_ts && matches!(scope, "full" | "rrd_matrix") && !ts_bundle.disruption_rows.is_empty() {
        let mut rows = vec![vec![
            CellVal::StyledText("Waktu".into(), 1),
            CellVal::StyledText("Host".into(), 1),
            CellVal::StyledText("Service".into(), 1),
            CellVal::StyledText("Gangguan (%)".into(), 1),
            CellVal::StyledText("Nilai Rata-rata".into(), 1),
            CellVal::StyledText("Severity".into(), 1),
        ]];
        rows.extend(ts_bundle.disruption_rows);
        sheets.push(Worksheet {
            name: "Matriks Gangguan".into(),
            rows,
        });
    }

    if sheets.is_empty() {
        sheets.push(Worksheet {
            name: "Ringkasan".into(),
            rows: vec![
                vec![CellVal::StyledText("Info".into(), 1)],
                vec![CellVal::Text(
                    "Tidak ada data sampel pada rentang atau filter yang dipilih.".into(),
                )],
            ],
        });
    }

    let slug = sanitize_slug(if f.exact_host.is_empty() {
        scope
    } else {
        &f.exact_host
    });
    let stamp = rustmon::now_unix();

    if fmt == "csv" {
        let mut csv = String::from("\u{FEFF}");
        for sh in &sheets {
            csv.push_str(&format!("# {}\r\n", sh.name));
            append_sheet_to_csv(&mut csv, sh, ',');
            csv.push_str("\r\n");
        }
        let fname = format!("rustmon_report_{slug}_{stamp}.csv");
        return Ok((
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{fname}\""),
                ),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
            csv.into_bytes(),
        )
            .into_response());
    }

    let chart_meta = Worksheet {
        name: "Grafik Metrik".into(),
        rows: vec![
            vec![
                CellVal::StyledText("Target Laporan".into(), 1),
                CellVal::StyledText("Periode".into(), 1),
                CellVal::StyledText("Jumlah Seri".into(), 1),
            ],
            vec![
                CellVal::Text(if f.exact_host.is_empty() {
                    "Semua Host".into()
                } else {
                    f.exact_host.clone()
                }),
                CellVal::Text(format!(
                    "{} s/d {}",
                    rustmon::format_ts_hm(f.start, 7),
                    rustmon::format_ts_hm(f.end, 7)
                )),
                CellVal::Num(ts_bundle.series_count as f64),
            ],
        ],
    };
    let chart_arg = if ts_bundle.charts.is_empty() {
        None
    } else {
        Some((&chart_meta, ts_bundle.charts.as_slice()))
    };
    let bytes = build_xlsx_bytes(&sheets, chart_arg);
    let fname = format!("rustmon_report_{slug}_{stamp}.xlsx");
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{fname}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    )
        .into_response())
}
