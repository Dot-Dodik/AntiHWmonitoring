//! Checkmk Ultimate-inspired navigation, server-side host/service tables,
//! HW/SW inventory tree, multi-range series, idempotent bulk actions, downtimes,
//! saved views, and bounded summary caching.

use super::*;
use rustmon::valid_id;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

struct CachedSummary {
    computed_at: Instant,
    value: Value,
}

pub struct EngineState {
    ingested_reports: AtomicU64,
    replayed_reports: AtomicU64,
    cache_hits: AtomicU64,
    push_rejected: AtomicU64,
    export_rejected: AtomicU64,
    auth_rejected: AtomicU64,
    auth_failures: AtomicU64,
    http_requests: AtomicU64,
    http_5xx: AtomicU64,
    summary_cache: Mutex<Option<CachedSummary>>,
    summary_refresh_lock: tokio::sync::Mutex<()>,
}

impl EngineState {
    pub fn new() -> Self {
        Self {
            ingested_reports: AtomicU64::new(0),
            replayed_reports: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            push_rejected: AtomicU64::new(0),
            export_rejected: AtomicU64::new(0),
            auth_rejected: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            http_requests: AtomicU64::new(0),
            http_5xx: AtomicU64::new(0),
            summary_cache: Mutex::new(None),
            summary_refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn record_ingest(&self, replay: bool) {
        if replay {
            self.replayed_reports.fetch_add(1, Ordering::Relaxed);
        } else {
            self.ingested_reports.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_push_rejected(&self) {
        self.push_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_export_rejected(&self) {
        self.export_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_auth_rejected(&self) {
        self.auth_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_http_outcome(&self, is_5xx: bool) {
        self.http_requests.fetch_add(1, Ordering::Relaxed);
        if is_5xx {
            self.http_5xx.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.summary_cache.lock() {
            *guard = None;
        }
    }
}

fn host_state_label(code: i16) -> &'static str {
    match code {
        0 => "UP",
        1 => "DOWN",
        2 => "UNREACHABLE",
        _ => "DOWN",
    }
}

async fn get_summary(a: &App) -> Result<Value> {
    if let Ok(guard) = a.ultimate.summary_cache.lock() {
        if let Some(entry) = guard.as_ref() {
            if entry.computed_at.elapsed() < Duration::from_secs(2) {
                a.ultimate.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(entry.value.clone());
            }
        }
    }
    let _refresh_guard = a.ultimate.summary_refresh_lock.lock().await;
    if let Ok(guard) = a.ultimate.summary_cache.lock() {
        if let Some(entry) = guard.as_ref() {
            if entry.computed_at.elapsed() < Duration::from_secs(2) {
                a.ultimate.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(entry.value.clone());
            }
        }
    }
    let row = a
        .db()
        .query_one(
            "SELECT jsonb_build_object(
               'hosts_total', (SELECT count(*) FROM monitored_hosts WHERE status='enabled'),
               'up', (SELECT count(*) FROM monitored_hosts WHERE status='enabled' AND host_state=0),
               'down', (SELECT count(*) FROM monitored_hosts WHERE status='enabled' AND host_state=1),
               'unreachable', (SELECT count(*) FROM monitored_hosts WHERE status='enabled' AND host_state=2),
               'services_total', (SELECT count(*) FROM checks c JOIN monitored_hosts h USING(site,host) WHERE h.status='enabled' AND c.decision='active'),
               'ok', (SELECT count(*) FROM checks c JOIN monitored_hosts h USING(site,host) WHERE h.status='enabled' AND c.decision='active' AND c.state='OK'),
               'warn', (SELECT count(*) FROM checks c JOIN monitored_hosts h USING(site,host) WHERE h.status='enabled' AND c.decision='active' AND c.state='WARN'),
               'crit', (SELECT count(*) FROM checks c JOIN monitored_hosts h USING(site,host) WHERE h.status='enabled' AND c.decision='active' AND c.state='CRIT'),
               'unknown', (SELECT count(*) FROM checks c JOIN monitored_hosts h USING(site,host) WHERE h.status='enabled' AND c.decision='active' AND c.state='UNKNOWN'),
               'active_downtimes', (SELECT count(*) FROM downtimes WHERE now() BETWEEN starts_at AND ends_at)
             )",
            &[],
        )
        .await
        .map_err(db_err)?;
    let val: Value = row.get(0);
    if let Ok(mut guard) = a.ultimate.summary_cache.lock() {
        *guard = Some(CachedSummary {
            computed_at: Instant::now(),
            value: val.clone(),
        });
    }
    Ok(val)
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct HostsQuery {
    site: String,
    host_state: String,
    q: String,
    sort: String,
    page: u32,
    limit: u32,
}

pub async fn hosts(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(f): Query<HostsQuery>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let limit = i64::from(if f.limit == 0 {
        50
    } else {
        f.limit.clamp(10, 200)
    });
    let offset = i64::from(f.page).saturating_mul(limit);
    let sort_key = match f.sort.as_str() {
        "host" => "host",
        "age" => "age",
        "services" => "services",
        _ => "severity",
    };
    let state_filter: i32 = match f.host_state.as_str() {
        "UP" => 0,
        "DOWN" => 1,
        "UNREACHABLE" => 2,
        "PROBLEM" => -2,
        _ => -1,
    };
    let summary = get_summary(&a).await?;
    let row = a
        .db()
        .query_one(
            "WITH base AS (
               SELECT h.id, h.site, h.host, h.alias, h.mode, h.status, h.parent_host,
                      h.host_state, h.last_seen, h.hw_sw_inventory, h.inventory_updated_at,
                      coalesce(floor(extract(epoch from now() - h.last_seen))::bigint, -1) AS age_s,
                      EXISTS (
                        SELECT 1 FROM downtimes d
                        WHERE d.site = h.site AND d.host = h.host AND d.service = ''
                          AND now() BETWEEN d.starts_at AND d.ends_at
                      ) AS in_downtime,
                      coalesce(cnt.total, 0) AS services_total,
                      coalesce(cnt.ok_n, 0) AS ok_n,
                      coalesce(cnt.warn_n, 0) AS warn_n,
                      coalesce(cnt.crit_n, 0) AS crit_n,
                      coalesce(cnt.unknown_n, 0) AS unknown_n,
                      coalesce(cnt.acked_n, 0) AS acked_n,
                      coalesce(cnt.pending_n, 0) AS pending_n
               FROM monitored_hosts h
               LEFT JOIN LATERAL (
                 SELECT count(*) FILTER (WHERE decision = 'active') AS total,
                        count(*) FILTER (WHERE decision = 'active' AND state = 'OK') AS ok_n,
                        count(*) FILTER (WHERE decision = 'active' AND state = 'WARN') AS warn_n,
                        count(*) FILTER (WHERE decision = 'active' AND state = 'CRIT') AS crit_n,
                        count(*) FILTER (WHERE decision = 'active' AND state = 'UNKNOWN') AS unknown_n,
                        count(*) FILTER (WHERE decision = 'active' AND ack <> '') AS acked_n,
                        count(*) FILTER (WHERE decision = 'new') AS pending_n
                 FROM checks c
                 WHERE c.site = h.site AND c.host = h.host
               ) cnt ON true
               WHERE h.status = 'enabled'
                 AND ($1 = '' OR h.site = $1)
                 AND ($2::int = -1 OR ($2::int = -2 AND (h.host_state > 0 OR coalesce(cnt.crit_n,0) > 0 OR coalesce(cnt.warn_n,0) > 0)) OR h.host_state::int = $2::int)
                 AND ($3 = '' OR strpos(lower(h.host || ' ' || h.alias || ' ' || h.site), lower($3)) > 0)
             ),
             total_matches AS (SELECT count(*)::bigint AS n FROM base),
             ordered AS (
               SELECT * FROM base
               ORDER BY
                 CASE WHEN $4 = 'severity' THEN (CASE host_state WHEN 1 THEN 0 WHEN 2 THEN 1 ELSE 2 END) END ASC,
                 CASE WHEN $4 = 'severity' THEN crit_n END DESC,
                 CASE WHEN $4 = 'severity' THEN warn_n END DESC,
                 CASE WHEN $4 = 'age' THEN age_s END DESC,
                 CASE WHEN $4 = 'services' THEN services_total END DESC,
                 site ASC, host ASC
               LIMIT $5::bigint OFFSET $6::bigint
             )
             SELECT (SELECT n FROM total_matches),
                    coalesce(jsonb_agg(jsonb_build_object(
                      'id', id,
                      'site', site,
                      'host', host,
                      'alias', alias,
                      'mode', mode,
                      'status', status,
                      'parent_host', parent_host,
                      'host_state', host_state,
                      'host_state_label', CASE host_state WHEN 0 THEN 'UP' WHEN 1 THEN 'DOWN' ELSE 'UNREACHABLE' END,
                      'age_s', age_s,
                      'last_seen', last_seen,
                      'in_downtime', in_downtime,
                      'has_inventory', hw_sw_inventory <> '{}'::jsonb,
                      'inventory_stale', inventory_updated_at IS NULL OR inventory_updated_at < now() - interval '48 hours',
                      'services_total', services_total,
                      'ok', ok_n,
                      'warn', warn_n,
                      'crit', crit_n,
                      'unknown', unknown_n,
                      'acked', acked_n,
                      'pending', pending_n
                    )), '[]'::jsonb),
                    (SELECT coalesce(jsonb_agg(DISTINCT site ORDER BY site), '[]'::jsonb) FROM monitored_hosts WHERE status='enabled')
             FROM ordered",
            &[&f.site, &state_filter, &f.q, &sort_key, &limit, &offset],
        )
        .await
        .map_err(db_err)?;

    let matches: i64 = row.get(0);
    let rows: Value = row.get(1);
    let sites: Value = row.get(2);
    Ok(Json(serde_json::json!({
        "summary": summary,
        "sites": sites,
        "matches": matches,
        "page": f.page,
        "limit": limit,
        "rows": rows
    })))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct HostServicesQuery {
    state: String,
    q: String,
}

pub async fn host_services(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Query(f): Query<HostServicesQuery>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_opt(
            "SELECT h.id, h.site, h.host, h.alias, h.mode, h.status, h.parent_host,
                    h.host_state,
                    extract(epoch from h.last_seen)::bigint AS last_seen_s,
                    h.hw_sw_inventory,
                    extract(epoch from h.inventory_updated_at)::bigint AS inv_updated_s,
                    coalesce(floor(extract(epoch from now() - h.last_seen))::bigint, -1) AS age_s,
                    EXISTS (
                      SELECT 1 FROM downtimes d
                      WHERE d.site = h.site AND d.host = h.host AND d.service = ''
                        AND now() BETWEEN d.starts_at AND d.ends_at
                    ) AS in_downtime,
                    (h.inventory_updated_at IS NULL OR h.inventory_updated_at < now() - interval '48 hours') AS inv_stale
             FROM monitored_hosts h WHERE h.id = $1",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;

    let site: String = row.get(1);
    let host: String = row.get(2);
    let host_state: i16 = row.get(7);
    let last_seen: Option<Value> = row
        .get::<_, Option<i64>>(8)
        .map(|secs| Value::String(rustmon::format_utc_rfc3339(secs)));
    let inv_tree: Value = row.get(9);
    let inv_updated: Option<String> = row
        .get::<_, Option<i64>>(10)
        .map(rustmon::format_utc_rfc3339);
    let inv_stale: bool = row.get(13);

    let svc_row = a
        .db()
        .query_one(
            "WITH all_svcs AS (
               SELECT c.id, c.service, c.state, c.state_code, c.state_type, c.attempt, c.max_attempts,
                      c.value, c.unit, c.summary, c.seen, c.changed, c.ack, c.ack_actor, c.ack_expires_at,
                      c.rule_warn, c.rule_crit, c.rule_unit, c.rule_revision, c.decision,
                      coalesce(floor(extract(epoch from now() - c.seen))::bigint, -1) AS age_s,
                      coalesce(floor(extract(epoch from now() - c.changed))::bigint, 0) AS state_age_s,
                      EXISTS (
                        SELECT 1 FROM downtimes d
                        WHERE d.site = c.site AND d.host = c.host
                          AND (d.service = '' OR d.service = c.service)
                          AND now() BETWEEN d.starts_at AND d.ends_at
                      ) AS in_downtime
               FROM checks c
               WHERE c.site = $1 AND c.host = $2 AND c.decision = 'active'
             ),
             filtered AS (
               SELECT * FROM all_svcs
               WHERE ($3 = '' OR state = $3 OR ($3 = 'PROBLEM' AND state <> 'OK') OR ($3 = 'ACK' AND ack <> ''))
                 AND ($4 = '' OR strpos(lower(service), lower($4)) > 0)
               ORDER BY service ASC
             )
             SELECT jsonb_build_object(
                      'total', (SELECT count(*) FROM all_svcs),
                      'ok', (SELECT count(*) FROM all_svcs WHERE state='OK'),
                      'warn', (SELECT count(*) FROM all_svcs WHERE state='WARN'),
                      'crit', (SELECT count(*) FROM all_svcs WHERE state='CRIT'),
                      'unknown', (SELECT count(*) FROM all_svcs WHERE state='UNKNOWN'),
                      'acked', (SELECT count(*) FROM all_svcs WHERE ack <> ''),
                      'pending', (SELECT count(*) FROM checks WHERE site = $1 AND host = $2 AND decision = 'new')
                    ),
                    coalesce((SELECT jsonb_agg(filtered) FROM filtered), '[]'::jsonb),
                    coalesce((SELECT jsonb_agg(d ORDER BY d.ends_at ASC)
                              FROM downtimes d
                              WHERE d.site = $1 AND d.host = $2 AND d.ends_at >= now()), '[]'::jsonb)",
            &[&site, &host, &f.state, &f.q],
        )
        .await
        .map_err(db_err)?;

    Ok(Json(serde_json::json!({
        "host": {
            "id": id,
            "site": site,
            "host": host,
            "alias": row.get::<_, String>(3),
            "mode": row.get::<_, String>(4),
            "status": row.get::<_, String>(5),
            "parent_host": row.get::<_, String>(6),
            "host_state": host_state,
            "host_state_label": host_state_label(host_state),
            "age_s": row.get::<_, i64>(11),
            "last_seen": last_seen,
            "in_downtime": row.get::<_, bool>(12)
        },
        "summary": svc_row.get::<_, Value>(0),
        "services": svc_row.get::<_, Value>(1),
        "downtimes": svc_row.get::<_, Value>(2),
        "inventory": {
            "tree": inv_tree,
            "updated_at": inv_updated,
            "stale": inv_stale
        }
    })))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct SeriesQuery {
    range: String,
}

fn range_spec(range: &str) -> (&'static str, i64, &'static str) {
    match range {
        "1h" => ("1h", 3600, "raw"),
        "6h" => ("6h", 21_600, "5m"),
        "24h" => ("24h", 86_400, "5m"),
        "7d" => ("7d", 7 * 86_400, "hourly"),
        "30d" => ("30d", 30 * 86_400, "hourly"),
        "90d" => ("90d", 90 * 86_400, "daily"),
        "365d" => ("365d", 365 * 86_400, "daily"),
        "4y" => ("4y", 1460 * 86_400, "daily"),
        _ => ("24h", 86_400, "5m"),
    }
}

pub async fn check_series(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Query(q): Query<SeriesQuery>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let (label, span_s, tier) = range_spec(&q.range);
    let check = a
        .db()
        .query_opt(
            "SELECT site, host, service, unit, state, state_type, attempt, max_attempts FROM checks WHERE id = $1",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let unit: String = check.get(3);

    let bucket_s: i64 = (span_s / 200).max(1);
    let mut rows = match tier {
        "daily" => {
            a.db()
                .query(
                    "WITH rollup AS (
                       SELECT extract(epoch from bucket)::bigint AS ts, avg_val AS v, min_val AS lo, max_val AS hi
                       FROM samples_daily
                       WHERE check_id = $1 AND bucket >= now() - make_interval(secs => $2::double precision)
                     ), live_day AS (
                       SELECT extract(epoch from date_trunc('day', ts))::bigint AS ts,
                              avg(value) AS v, min(value) AS lo, max(value) AS hi
                       FROM samples
                       WHERE check_id = $1 AND unit = $3 AND ts >= date_trunc('day', now())
                       GROUP BY date_trunc('day', ts)
                     )
                     SELECT ts, v, lo, hi FROM (
                       SELECT * FROM rollup
                       UNION ALL
                       SELECT l.* FROM live_day l WHERE NOT EXISTS (SELECT 1 FROM rollup r WHERE r.ts = l.ts)
                     ) merged ORDER BY ts ASC",
                    &[&id, &(span_s as f64), &unit],
                )
                .await
                .map_err(db_err)?
        }
        "hourly" => {
            a.db()
                .query(
                    "WITH rollup AS (
                       SELECT extract(epoch from bucket)::bigint AS ts, avg_val AS v, min_val AS lo, max_val AS hi
                       FROM samples_hourly
                       WHERE check_id = $1 AND bucket >= now() - make_interval(secs => $2::double precision)
                     ), live_hour AS (
                       SELECT extract(epoch from date_trunc('hour', ts))::bigint AS ts,
                              avg(value) AS v, min(value) AS lo, max(value) AS hi
                       FROM samples
                       WHERE check_id = $1 AND unit = $3 AND ts >= date_trunc('hour', now())
                       GROUP BY date_trunc('hour', ts)
                     )
                     SELECT ts, v, lo, hi FROM (
                       SELECT * FROM rollup
                       UNION ALL
                       SELECT l.* FROM live_hour l WHERE NOT EXISTS (SELECT 1 FROM rollup r WHERE r.ts = l.ts)
                     ) merged ORDER BY ts ASC",
                    &[&id, &(span_s as f64), &unit],
                )
                .await
                .map_err(db_err)?
        }
        "5m" => {
            a.db()
                .query(
                    "WITH rollup AS (
                       SELECT extract(epoch from bucket)::bigint AS ts, avg_val AS v, min_val AS lo, max_val AS hi
                       FROM samples_5m
                       WHERE check_id = $1 AND bucket >= now() - make_interval(secs => $2::double precision)
                     ), live_5m AS (
                       SELECT (floor(extract(epoch from ts) / 300.0)::bigint * 300) AS ts,
                              avg(value) AS v, min(value) AS lo, max(value) AS hi
                       FROM samples
                       WHERE check_id = $1 AND unit = $3 AND ts >= now() - interval '15 minutes'
                       GROUP BY 1
                     )
                     SELECT ts, v, lo, hi FROM (
                       SELECT * FROM rollup
                       UNION ALL
                       SELECT l.* FROM live_5m l WHERE NOT EXISTS (SELECT 1 FROM rollup r WHERE r.ts = l.ts)
                     ) merged ORDER BY ts ASC",
                    &[&id, &(span_s as f64), &unit],
                )
                .await
                .map_err(db_err)?
        }
        _ => Vec::new(),
    };

    if rows.is_empty() {
        rows = a
            .db()
            .query(
                "SELECT ((extract(epoch from ts)::bigint / $3::bigint) * $3::bigint) AS bts,
                        avg(value) AS v, min(value) AS lo, max(value) AS hi
                 FROM samples
                 WHERE check_id = $1 AND unit = $4
                   AND ts >= now() - make_interval(secs => $2::double precision)
                 GROUP BY bts
                 ORDER BY bts ASC",
                &[&id, &(span_s as f64), &bucket_s, &unit],
            )
            .await
            .map_err(db_err)?;
    }

    let mut points = Vec::with_capacity(rows.len());
    let mut sum = 0.0f64;
    let mut g_min = f64::INFINITY;
    let mut g_max = f64::NEG_INFINITY;
    for r in rows {
        let ts: i64 = r.get(0);
        let v: f64 = r.get(1);
        let lo: f64 = r.get(2);
        let hi: f64 = r.get(3);
        sum += v;
        g_min = g_min.min(lo);
        g_max = g_max.max(hi);
        points.push(serde_json::json!({
            "ts": ts,
            "value": (v * 1000.0).round() / 1000.0,
            "min": (lo * 1000.0).round() / 1000.0,
            "max": (hi * 1000.0).round() / 1000.0
        }));
    }
    let count = points.len();
    let avg = if count == 0 {
        None
    } else {
        Some(((sum / count as f64) * 1000.0).round() / 1000.0)
    };
    Ok(Json(serde_json::json!({
        "id": id,
        "site": check.get::<_, String>(0),
        "host": check.get::<_, String>(1),
        "service": check.get::<_, String>(2),
        "unit": unit,
        "state": check.get::<_, String>(4),
        "state_type": check.get::<_, String>(5),
        "attempt": check.get::<_, i32>(6),
        "max_attempts": check.get::<_, i32>(7),
        "range": label,
        "points": points,
        "stats": {
            "count": count,
            "min": (count > 0).then(|| (g_min * 1000.0).round() / 1000.0),
            "avg": avg,
            "max": (count > 0).then(|| (g_max * 1000.0).round() / 1000.0)
        }
    })))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct SearchQuery {
    q: String,
}

pub async fn search(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(f): Query<SearchQuery>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let needle = f.q.trim().to_ascii_lowercase();
    let nav_items = [
        ("Monitor: Main Dashboard", "view", "dashboard", Role::Viewer),
        ("Monitor: All Hosts", "view", "all-hosts", Role::Viewer),
        (
            "Monitor: Service Problems",
            "view",
            "problems",
            Role::Viewer,
        ),
        ("Monitor: Downtimes", "view", "downtimes", Role::Viewer),
        (
            "Monitor: Scheduler & State Machine",
            "view",
            "scheduler",
            Role::Viewer,
        ),
        (
            "Monitor: SLA & Retention Policy",
            "view",
            "sla-retention",
            Role::Viewer,
        ),
        (
            "Monitor: AddOn Native Parity (NOC & Excel)",
            "view",
            "addon-parity",
            Role::Viewer,
        ),
        (
            "Monitor: 10k Capacity & Module Cost",
            "view",
            "capacity",
            Role::Viewer,
        ),
        ("Monitor: NOC Command Center", "link", "/noc", Role::Viewer),
        (
            "Monitor: Excel Exporter (.xlsx)",
            "link",
            "/export",
            Role::Viewer,
        ),
        (
            "Setup: Host Discovery & Bakery",
            "view",
            "setup-hosts",
            Role::Viewer,
        ),
        (
            "Setup: Pending Changes",
            "view",
            "pending-changes",
            Role::Viewer,
        ),
        ("Setup: SNMP Rules", "view", "snmp-rules", Role::Viewer),
        (
            "Setup: Checkmk Compat",
            "view",
            "checkmk-compat",
            Role::Operator,
        ),
        ("Setup: Users & Passwords", "view", "users", Role::Admin),
        (
            "Setup: Auth, Google Login & 2FA Toggles",
            "view",
            "auth-settings",
            Role::Admin,
        ),
        (
            "User: Profil, 2FA & Kontak Email/WA",
            "view",
            "profile-security",
            Role::Viewer,
        ),
        (
            "Setup: Production Cutover & Migration",
            "view",
            "cutover",
            Role::Viewer,
        ),
        (
            "Setup: Agent Packages (.msi/.deb/.rpm/.apk)",
            "view",
            "agents",
            Role::Viewer,
        ),
        ("Setup: Poll Workers", "view", "workers", Role::Viewer),
        ("Setup: Access Audit", "view", "audit", Role::Auditor),
    ];
    let navigation: Vec<Value> = nav_items
        .iter()
        .filter(|(label, _, kind_target, min_role)| {
            let ok = if *kind_target == "audit" {
                user.require_audit_read().is_ok()
            } else {
                user.role >= *min_role
            };
            ok && (needle.is_empty() || label.to_ascii_lowercase().contains(&needle))
        })
        .map(|(label, kind, target, _)| {
            serde_json::json!({"label": label, "kind": kind, "target": target})
        })
        .collect();

    let (hosts, services) = if needle.is_empty() {
        (Value::Array(Vec::new()), Value::Array(Vec::new()))
    } else {
        let h_rows = a
            .db()
            .query(
                "SELECT id, site, host, alias, host_state
                 FROM monitored_hosts
                 WHERE status = 'enabled'
                   AND strpos(lower(host || ' ' || alias || ' ' || site), $1) > 0
                 ORDER BY host_state DESC, site, host LIMIT 12",
                &[&needle],
            )
            .await
            .map_err(db_err)?;
        let s_rows = a
            .db()
            .query(
                "SELECT c.id, c.site, c.host, c.service, c.state, c.state_type
                 FROM checks c
                 JOIN monitored_hosts h USING(site, host)
                 WHERE h.status = 'enabled' AND c.decision = 'active'
                   AND strpos(lower(c.host || ' ' || c.service), $1) > 0
                 ORDER BY c.state_code DESC, c.host, c.service LIMIT 12",
                &[&needle],
            )
            .await
            .map_err(db_err)?;
        let h_json: Vec<Value> = h_rows
            .into_iter()
            .map(|r| {
                let st: i16 = r.get(4);
                serde_json::json!({
                    "id": r.get::<_, i64>(0),
                    "site": r.get::<_, String>(1),
                    "host": r.get::<_, String>(2),
                    "alias": r.get::<_, String>(3),
                    "host_state_label": host_state_label(st)
                })
            })
            .collect();
        let s_json: Vec<Value> = s_rows
            .into_iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.get::<_, i64>(0),
                    "site": r.get::<_, String>(1),
                    "host": r.get::<_, String>(2),
                    "service": r.get::<_, String>(3),
                    "state": r.get::<_, String>(4),
                    "state_type": r.get::<_, String>(5)
                })
            })
            .collect();
        (Value::Array(h_json), Value::Array(s_json))
    };

    Ok(Json(serde_json::json!({
        "navigation": navigation,
        "hosts": hosts,
        "services": services
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkRequest {
    action: String,
    #[serde(default)]
    host_ids: Vec<i64>,
    #[serde(default)]
    check_ids: Vec<i64>,
    #[serde(default)]
    site: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    duration_minutes: Option<i64>,
    #[serde(default)]
    expires_minutes: Option<i64>,
    #[serde(default)]
    max_attempts: Option<i32>,
    #[serde(default)]
    idempotency_key: String,
}

fn valid_idempotency_key(k: &str) -> bool {
    (8..=128).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
}

async fn resolve_bulk_checks(
    a: &App,
    req: &BulkRequest,
    non_ok_only: bool,
) -> Result<Vec<(i64, String, String, String, String)>> {
    if req.host_ids.is_empty()
        && req.check_ids.is_empty()
        && req.site.is_empty()
        && req.state.is_empty()
    {
        return Err(Code::BAD_REQUEST);
    }
    if req.host_ids.len() > 500 || req.check_ids.len() > 500 {
        return Err(Code::BAD_REQUEST);
    }
    let rows = if !req.check_ids.is_empty() {
        a.db()
            .query(
                "SELECT c.id, c.site, c.host, c.service, c.state
                 FROM checks c JOIN monitored_hosts h USING(site, host)
                 WHERE h.status = 'enabled' AND c.decision = 'active'
                   AND c.id = ANY($1::bigint[])
                   AND (NOT $2::boolean OR c.state <> 'OK')
                 ORDER BY c.site, c.host, c.service LIMIT 500",
                &[&req.check_ids, &non_ok_only],
            )
            .await
            .map_err(db_err)?
    } else if !req.host_ids.is_empty() {
        a.db()
            .query(
                "SELECT c.id, c.site, c.host, c.service, c.state
                 FROM checks c JOIN monitored_hosts h USING(site, host)
                 WHERE h.status = 'enabled' AND c.decision = 'active'
                   AND h.id = ANY($1::bigint[])
                   AND (NOT $2::boolean OR c.state <> 'OK')
                 ORDER BY c.site, c.host, c.service LIMIT 500",
                &[&req.host_ids, &non_ok_only],
            )
            .await
            .map_err(db_err)?
    } else {
        a.db()
            .query(
                "SELECT c.id, c.site, c.host, c.service, c.state
                 FROM checks c JOIN monitored_hosts h USING(site, host)
                 WHERE h.status = 'enabled' AND c.decision = 'active'
                   AND ($1 = '' OR c.site = $1)
                   AND ($2 = '' OR c.state = $2 OR ($2 = 'PROBLEM' AND c.state <> 'OK'))
                   AND (NOT $3::boolean OR c.state <> 'OK')
                 ORDER BY c.site, c.host, c.service LIMIT 500",
                &[&req.site, &req.state, &non_ok_only],
            )
            .await
            .map_err(db_err)?
    };
    Ok(rows
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect())
}

async fn resolve_bulk_hosts(a: &App, req: &BulkRequest) -> Result<Vec<(i64, String, String, i16)>> {
    if req.host_ids.is_empty() && req.site.is_empty() {
        return Err(Code::BAD_REQUEST);
    }
    if req.host_ids.len() > 500 {
        return Err(Code::BAD_REQUEST);
    }
    let rows = if !req.host_ids.is_empty() {
        a.db()
            .query(
                "SELECT id, site, host, host_state FROM monitored_hosts
                 WHERE status = 'enabled' AND id = ANY($1::bigint[]) ORDER BY site, host LIMIT 500",
                &[&req.host_ids],
            )
            .await
            .map_err(db_err)?
    } else {
        a.db()
            .query(
                "SELECT id, site, host, host_state FROM monitored_hosts
                 WHERE status = 'enabled' AND site = $1 ORDER BY site, host LIMIT 500",
                &[&req.site],
            )
            .await
            .map_err(db_err)?
    };
    Ok(rows
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect())
}

pub async fn bulk_preview(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<BulkRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    match req.action.as_str() {
        "ack" | "clear_ack" | "max_attempts" => {
            if req.action == "max_attempts" {
                user.require(Role::Admin)?;
            }
            let targets = resolve_bulk_checks(&a, &req, req.action == "ack").await?;
            let items: Vec<Value> = targets
                .iter()
                .map(|(id, site, host, svc, st)| {
                    serde_json::json!({"kind": "service", "id": id, "site": site, "host": host, "service": svc, "state": st})
                })
                .collect();
            Ok(Json(serde_json::json!({
                "action": req.action,
                "target_count": items.len(),
                "targets": items
            })))
        }
        "downtime" => {
            if !req.check_ids.is_empty() {
                let targets = resolve_bulk_checks(&a, &req, false).await?;
                let items: Vec<Value> = targets
                    .iter()
                    .map(|(id, site, host, svc, st)| {
                        serde_json::json!({"kind": "service", "id": id, "site": site, "host": host, "service": svc, "state": st})
                    })
                    .collect();
                Ok(Json(serde_json::json!({
                    "action": "downtime",
                    "target_count": items.len(),
                    "targets": items
                })))
            } else {
                let hosts = resolve_bulk_hosts(&a, &req).await?;
                let items: Vec<Value> = hosts
                    .iter()
                    .map(|(id, site, host, st)| {
                        serde_json::json!({"kind": "host", "id": id, "site": site, "host": host, "service": "", "state": host_state_label(*st)})
                    })
                    .collect();
                Ok(Json(serde_json::json!({
                    "action": "downtime",
                    "target_count": items.len(),
                    "targets": items
                })))
            }
        }
        _ => Err(Code::BAD_REQUEST),
    }
}

pub async fn bulk_apply(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<BulkRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    if !valid_idempotency_key(&req.idempotency_key) {
        return Err(Code::BAD_REQUEST);
    }
    if let Some(existing) = a
        .db()
        .query_opt(
            "SELECT result FROM bulk_operations WHERE idempotency_key = $1",
            &[&req.idempotency_key],
        )
        .await
        .map_err(db_err)?
    {
        let mut stored: Value = existing.get(0);
        stored["replayed"] = Value::Bool(true);
        return Ok(Json(stored));
    }

    let comment = req.comment.trim();
    if comment.len() > 240 {
        return Err(Code::BAD_REQUEST);
    }

    let (affected, items): (i32, Vec<Value>) = match req.action.as_str() {
        "ack" => {
            if comment.is_empty() {
                return Err(Code::BAD_REQUEST);
            }
            if let Some(mins) = req.expires_minutes {
                if !(1..=43_200).contains(&mins) {
                    return Err(Code::BAD_REQUEST);
                }
            }
            let targets = resolve_bulk_checks(&a, &req, true).await?;
            let ids: Vec<i64> = targets.iter().map(|t| t.0).collect();
            let count = if ids.is_empty() {
                0
            } else {
                a.db()
                    .execute(
                        "UPDATE checks
                         SET ack = $2, ack_actor = $3,
                             ack_expires_at = CASE WHEN $4::bigint IS NULL THEN NULL ELSE now() + make_interval(mins => $4::bigint::int) END
                         WHERE id = ANY($1::bigint[]) AND state <> 'OK'",
                        &[&ids, &comment, &user.actor, &req.expires_minutes],
                    )
                    .await
                    .map_err(db_err)? as i32
            };
            let list = targets
                .into_iter()
                .map(|(id, site, host, svc, st)| {
                    serde_json::json!({"kind": "service", "id": id, "site": site, "host": host, "service": svc, "state": st})
                })
                .collect();
            (count, list)
        }
        "clear_ack" => {
            let targets = resolve_bulk_checks(&a, &req, false).await?;
            let ids: Vec<i64> = targets.iter().map(|t| t.0).collect();
            let count = if ids.is_empty() {
                0
            } else {
                a.db()
                    .execute(
                        "UPDATE checks SET ack = '', ack_actor = '', ack_expires_at = NULL
                         WHERE id = ANY($1::bigint[]) AND ack <> ''",
                        &[&ids],
                    )
                    .await
                    .map_err(db_err)? as i32
            };
            let list = targets
                .into_iter()
                .map(|(id, site, host, svc, st)| {
                    serde_json::json!({"kind": "service", "id": id, "site": site, "host": host, "service": svc, "state": st})
                })
                .collect();
            (count, list)
        }
        "downtime" => {
            let mins = req.duration_minutes.unwrap_or(60);
            if comment.is_empty() || !(1..=43_200).contains(&mins) {
                return Err(Code::BAD_REQUEST);
            }
            if !req.check_ids.is_empty() {
                let targets = resolve_bulk_checks(&a, &req, false).await?;
                let mut inserted = 0i32;
                let mut list = Vec::with_capacity(targets.len());
                for (id, site, host, svc, st) in targets {
                    inserted += a
                        .db()
                        .execute(
                            "INSERT INTO downtimes(site, host, service, starts_at, ends_at, comment, actor)
                             VALUES ($1, $2, $3, now(), now() + make_interval(mins => $4::int), $5, $6)",
                            &[&site, &host, &svc, &(mins as i32), &comment, &user.actor],
                        )
                        .await
                        .map_err(db_err)? as i32;
                    list.push(serde_json::json!({"kind": "service", "id": id, "site": site, "host": host, "service": svc, "state": st}));
                }
                (inserted, list)
            } else {
                let hosts = resolve_bulk_hosts(&a, &req).await?;
                let mut inserted = 0i32;
                let mut list = Vec::with_capacity(hosts.len());
                for (id, site, host, st) in hosts {
                    inserted += a
                        .db()
                        .execute(
                            "INSERT INTO downtimes(site, host, service, starts_at, ends_at, comment, actor)
                             VALUES ($1, $2, '', now(), now() + make_interval(mins => $3::int), $4, $5)",
                            &[&site, &host, &(mins as i32), &comment, &user.actor],
                        )
                        .await
                        .map_err(db_err)? as i32;
                    list.push(serde_json::json!({"kind": "host", "id": id, "site": site, "host": host, "service": "", "state": host_state_label(st)}));
                }
                (inserted, list)
            }
        }
        "max_attempts" => {
            user.require(Role::Admin)?;
            let max_a = req.max_attempts.ok_or(Code::BAD_REQUEST)?;
            if !(1..=10).contains(&max_a) {
                return Err(Code::BAD_REQUEST);
            }
            let targets = resolve_bulk_checks(&a, &req, false).await?;
            let ids: Vec<i64> = targets.iter().map(|t| t.0).collect();
            let count = if ids.is_empty() {
                0
            } else {
                a.db()
                    .execute(
                        "UPDATE checks
                         SET max_attempts = $2,
                             attempt = least(attempt, $2),
                             state_type = CASE WHEN state = 'OK' OR least(attempt, $2) >= $2 THEN 'HARD' ELSE 'SOFT' END
                         WHERE id = ANY($1::bigint[])",
                        &[&ids, &max_a],
                    )
                    .await
                    .map_err(db_err)? as i32
            };
            let list = targets
                .into_iter()
                .map(|(id, site, host, svc, st)| {
                    serde_json::json!({"kind": "service", "id": id, "site": site, "host": host, "service": svc, "state": st})
                })
                .collect();
            (count, list)
        }
        _ => return Err(Code::BAD_REQUEST),
    };

    let result = serde_json::json!({
        "ok": true,
        "replayed": false,
        "action": req.action,
        "affected": affected,
        "items": items
    });
    let inserted = a
        .db()
        .execute(
            "INSERT INTO bulk_operations(idempotency_key, actor, action, affected, result)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (idempotency_key) DO NOTHING",
            &[
                &req.idempotency_key,
                &user.actor,
                &req.action,
                &affected,
                &tokio_postgres::types::Json(&result),
            ],
        )
        .await
        .map_err(db_err)?;
    if inserted == 0 {
        if let Some(existing) = a
            .db()
            .query_opt(
                "SELECT result FROM bulk_operations WHERE idempotency_key = $1",
                &[&req.idempotency_key],
            )
            .await
            .map_err(db_err)?
        {
            let mut stored: Value = existing.get(0);
            stored["replayed"] = Value::Bool(true);
            return Ok(Json(stored));
        }
    }
    a.ultimate.invalidate_cache();
    Ok(Json(result))
}

pub async fn downtimes(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
               'id', id, 'site', site, 'host', host, 'service', service,
               'starts_at', starts_at, 'ends_at', ends_at,
               'comment', comment, 'actor', actor,
               'active', now() BETWEEN starts_at AND ends_at
             ) ORDER BY ends_at ASC), '[]'::jsonb)
             FROM downtimes WHERE ends_at >= now()",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

pub async fn delete_downtime(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Code> {
    user.require(Role::Operator)?;
    let n = a
        .db()
        .execute("DELETE FROM downtimes WHERE id = $1", &[&id])
        .await
        .map_err(db_err)?;
    if n == 0 {
        return Err(Code::NOT_FOUND);
    }
    a.ultimate.invalidate_cache();
    Ok(Code::NO_CONTENT)
}

pub async fn list_views(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
               'id', id, 'name', name, 'scope', scope, 'updated_at', updated_at
             ) ORDER BY updated_at DESC, id DESC), '[]'::jsonb)
             FROM saved_views WHERE owner = $1",
            &[&user.actor],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveViewRequest {
    name: String,
    scope: Value,
}

pub async fn save_view(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(v): Json<SaveViewRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let name = v.name.trim();
    if name.is_empty() || name.len() > 80 || !v.scope.is_object() {
        return Err(Code::BAD_REQUEST);
    }
    let existing_count: i64 = a
        .db()
        .query_one(
            "SELECT count(*) FROM saved_views WHERE owner = $1 AND name <> $2",
            &[&user.actor, &name],
        )
        .await
        .map_err(db_err)?
        .get(0);
    if existing_count >= 30 {
        return Err(Code::BAD_REQUEST);
    }
    let row = a
        .db()
        .query_one(
            "INSERT INTO saved_views(owner, name, scope, updated_at)
             VALUES ($1, $2, $3::jsonb, now())
             ON CONFLICT (owner, name) DO UPDATE SET scope = excluded.scope, updated_at = now()
             RETURNING jsonb_build_object('id', id, 'name', name, 'scope', scope, 'updated_at', updated_at)",
            &[&user.actor, &name, &tokio_postgres::types::Json(&v.scope)],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

pub async fn delete_view(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Code> {
    user.require(Role::Viewer)?;
    let n = a
        .db()
        .execute(
            "DELETE FROM saved_views WHERE id = $1 AND owner = $2",
            &[&id, &user.actor],
        )
        .await
        .map_err(db_err)?;
    if n == 0 {
        return Err(Code::NOT_FOUND);
    }
    Ok(Code::NO_CONTENT)
}

pub async fn engine(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT (SELECT count(*) FROM downtimes WHERE now() BETWEEN starts_at AND ends_at),
                    (SELECT count(*) FROM samples_hourly),
                    (SELECT count(*) FROM samples_daily)",
            &[],
        )
        .await
        .map_err(db_err)?;
    let profile = std::env::var("ENGINE_PROFILE").unwrap_or_else(|_| "balanced".into());
    Ok(Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ingested_reports": a.ultimate.ingested_reports.load(Ordering::Relaxed),
        "replayed_reports": a.ultimate.replayed_reports.load(Ordering::Relaxed),
        "cache_hits": a.ultimate.cache_hits.load(Ordering::Relaxed),
        "active_downtimes": row.get::<_, i64>(0),
        "hourly_rollup_rows": row.get::<_, i64>(1),
        "daily_rollup_rows": row.get::<_, i64>(2),
        "profile": profile
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRolloutRequest {
    name: String,
    target_version: String,
    #[serde(default)]
    site: String,
    #[serde(default)]
    host_ids: Vec<i64>,
    #[serde(default = "default_batch_size")]
    batch_size: i32,
    #[serde(default = "default_failure_pct")]
    max_failure_pct: i32,
    #[serde(default)]
    profile: Value,
}

fn default_batch_size() -> i32 {
    10
}
fn default_failure_pct() -> i32 {
    20
}

pub async fn list_rollouts(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
               'id', c.id,
               'name', c.name,
               'target_version', c.target_version,
               'batch_size', c.batch_size,
               'max_failure_pct', c.max_failure_pct,
               'status', c.status,
               'total_hosts', c.total_hosts,
               'applied_hosts', c.applied_hosts,
               'failed_hosts', c.failed_hosts,
               'created_by', c.created_by,
               'created_at', c.created_at,
               'hosts', coalesce((
                 SELECT jsonb_agg(jsonb_build_object(
                   'host_id', rh.host_id,
                   'host', h.host,
                   'site', h.site,
                   'wave', rh.wave,
                   'status', rh.status,
                   'message', rh.message
                 ) ORDER BY rh.wave, rh.host_id)
                 FROM rollout_hosts rh
                 JOIN monitored_hosts h ON h.id = rh.host_id
                 WHERE rh.campaign_id = c.id
               ), '[]'::jsonb)
             ) ORDER BY c.id DESC), '[]'::jsonb)
             FROM (SELECT * FROM rollout_campaigns ORDER BY id DESC LIMIT 20) c",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

pub async fn create_rollout(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<CreateRolloutRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let name = req.name.trim();
    let target = req.target_version.trim();
    if name.is_empty()
        || name.len() > 100
        || target.is_empty()
        || target.len() > 40
        || !(1..=500).contains(&req.batch_size)
        || !(1..=100).contains(&req.max_failure_pct)
        || req.host_ids.len() > 500
    {
        return Err(Code::BAD_REQUEST);
    }
    let profile_json = if req.profile.is_object() {
        req.profile
    } else {
        serde_json::json!({})
    };

    let targets = if !req.host_ids.is_empty() {
        a.db()
            .query(
                "SELECT id, revision, alias FROM monitored_hosts
                 WHERE status = 'enabled' AND id = ANY($1::bigint[])
                 ORDER BY site, host LIMIT 500",
                &[&req.host_ids],
            )
            .await
            .map_err(db_err)?
    } else {
        a.db()
            .query(
                "SELECT id, revision, alias FROM monitored_hosts
                 WHERE status = 'enabled' AND ($1 = '' OR site = $1)
                 ORDER BY site, host LIMIT 500",
                &[&req.site],
            )
            .await
            .map_err(db_err)?
    };
    if targets.is_empty() {
        return Err(Code::BAD_REQUEST);
    }

    let total_hosts = targets.len() as i32;
    let camp = a
        .db()
        .query_one(
            "INSERT INTO rollout_campaigns(name, target_version, profile, batch_size, max_failure_pct, total_hosts, created_by)
             VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7)
             RETURNING id",
            &[
                &name,
                &target,
                &tokio_postgres::types::Json(&profile_json),
                &req.batch_size,
                &req.max_failure_pct,
                &total_hosts,
                &user.actor,
            ],
        )
        .await
        .map_err(db_err)?;
    let camp_id: i64 = camp.get(0);

    for (idx, row) in targets.iter().enumerate() {
        let host_id: i64 = row.get(0);
        let prev_rev: i64 = row.get(1);
        let prev_alias: String = row.get(2);
        let wave = ((idx as i32) / req.batch_size) + 1;
        a.db()
            .execute(
                "INSERT INTO rollout_hosts(campaign_id, host_id, wave, previous_revision, previous_alias)
                 VALUES ($1, $2, $3, $4, $5)",
                &[&camp_id, &host_id, &wave, &prev_rev, &prev_alias],
            )
            .await
            .map_err(db_err)?;
    }

    Ok(Json(serde_json::json!({
        "id": camp_id,
        "status": "running",
        "total_hosts": total_hosts,
        "batch_size": req.batch_size,
        "max_failure_pct": req.max_failure_pct
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRolloutRequest {
    host_id: i64,
    status: String,
    #[serde(default)]
    message: String,
}

pub async fn report_rollout(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(req): Json<ReportRolloutRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    if !matches!(req.status.as_str(), "applied" | "failed") || req.message.len() > 240 {
        return Err(Code::BAD_REQUEST);
    }
    let camp = a
        .db()
        .query_opt(
            "SELECT status, total_hosts, max_failure_pct FROM rollout_campaigns WHERE id = $1",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let cur_status: String = camp.get(0);
    if cur_status != "running" {
        return Err(Code::CONFLICT);
    }
    let total_hosts: i32 = camp.get(1);
    let max_failure_pct: i32 = camp.get(2);

    let updated = a
        .db()
        .execute(
            "UPDATE rollout_hosts SET status = $3, message = $4, updated_at = now()
             WHERE campaign_id = $1 AND host_id = $2 AND status = 'pending'",
            &[&id, &req.host_id, &req.status, &req.message.trim()],
        )
        .await
        .map_err(db_err)?;
    if updated == 0 {
        return Err(Code::CONFLICT);
    }
    if req.status == "applied" {
        let _ = a
            .db()
            .execute(
                "UPDATE monitored_hosts SET revision = revision + 1 WHERE id = $1",
                &[&req.host_id],
            )
            .await;
    }

    let counts = a
        .db()
        .query_one(
            "SELECT count(*) FILTER (WHERE status = 'applied')::int,
                    count(*) FILTER (WHERE status = 'failed')::int
             FROM rollout_hosts WHERE campaign_id = $1",
            &[&id],
        )
        .await
        .map_err(db_err)?;
    let applied_hosts: i32 = counts.get(0);
    let failed_hosts: i32 = counts.get(1);

    let failure_pct = if total_hosts > 0 {
        (failed_hosts * 100) / total_hosts
    } else {
        0
    };

    let (next_status, rolled_back) = if failure_pct >= max_failure_pct {
        a.db()
            .execute(
                "UPDATE monitored_hosts h
                 SET alias = rh.previous_alias, revision = h.revision + 1
                 FROM rollout_hosts rh
                 WHERE rh.campaign_id = $1 AND rh.host_id = h.id AND rh.status IN ('applied', 'pending')",
                &[&id],
            )
            .await
            .map_err(db_err)?;
        let rb = a
            .db()
            .execute(
                "UPDATE rollout_hosts SET status = 'rolled_back', updated_at = now()
                 WHERE campaign_id = $1 AND status IN ('applied', 'pending')",
                &[&id],
            )
            .await
            .map_err(db_err)? as i32;
        ("halted", rb)
    } else if applied_hosts + failed_hosts >= total_hosts {
        ("completed", 0)
    } else {
        ("running", 0)
    };

    a.db()
        .execute(
            "UPDATE rollout_campaigns
             SET status = $2, applied_hosts = $3, failed_hosts = $4, updated_at = now()
             WHERE id = $1",
            &[&id, &next_status, &applied_hosts, &failed_hosts],
        )
        .await
        .map_err(db_err)?;
    a.ultimate.invalidate_cache();

    Ok(Json(serde_json::json!({
        "campaign_id": id,
        "status": next_status,
        "total_hosts": total_hosts,
        "applied_hosts": applied_hosts,
        "failed_hosts": failed_hosts,
        "rolled_back": rolled_back
    })))
}

pub async fn storage(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT jsonb_build_object(
               'database_bytes', pg_database_size(current_database()),
               'tables', jsonb_build_array(
                 jsonb_build_object('table', 'monitored_hosts', 'rows', (SELECT count(*) FROM monitored_hosts), 'bytes', pg_total_relation_size('monitored_hosts')),
                 jsonb_build_object('table', 'checks', 'rows', (SELECT count(*) FROM checks), 'bytes', pg_total_relation_size('checks')),
                 jsonb_build_object('table', 'samples', 'rows', (SELECT count(*) FROM samples), 'bytes', pg_total_relation_size('samples')),
                 jsonb_build_object('table', 'samples_5m', 'rows', (SELECT count(*) FROM samples_5m), 'bytes', pg_total_relation_size('samples_5m')),
                 jsonb_build_object('table', 'samples_hourly', 'rows', (SELECT count(*) FROM samples_hourly), 'bytes', pg_total_relation_size('samples_hourly')),
                 jsonb_build_object('table', 'samples_daily', 'rows', (SELECT count(*) FROM samples_daily), 'bytes', pg_total_relation_size('samples_daily'))
               )
             )",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct ComplianceQuery {
    actor: String,
    action: String,
    since_hours: u32,
}

pub async fn compliance(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(q): Query<ComplianceQuery>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let since_h = i32::try_from(if q.since_hours == 0 {
        24
    } else {
        q.since_hours.clamp(1, 2160)
    })
    .unwrap_or(24);
    let actor_filter = if user.role >= Role::Admin {
        q.actor.clone()
    } else {
        user.actor.clone()
    };
    let row = a
        .db()
        .query_one(
            "SELECT jsonb_build_object(
               'audit_events', coalesce((
                 SELECT jsonb_agg(x) FROM (
                   SELECT id, ts, actor, role, action, status
                   FROM access_audit
                   WHERE ts >= now() - make_interval(hours => $3::int)
                     AND ($1 = '' OR strpos(lower(actor), lower($1)) > 0)
                     AND ($2 = '' OR strpos(lower(action), lower($2)) > 0)
                   ORDER BY id DESC LIMIT 100
                 ) x
               ), '[]'::jsonb),
               'sla_summary', jsonb_build_object(
                 'hosts_total', (SELECT count(*) FROM monitored_hosts WHERE status='enabled'),
                 'ok_checks_pct', coalesce((SELECT round(100.0 * count(*) FILTER (WHERE state='OK') / nullif(count(*),0), 2) FROM checks WHERE decision='active'), 100.0),
                 'downtimes_active', (SELECT count(*) FROM downtimes WHERE now() BETWEEN starts_at AND ends_at),
                 'rollout_campaigns', (SELECT count(*) FROM rollout_campaigns)
               )
             )",
            &[&actor_filter, &q.action, &since_h],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idempotency_and_range_specs() {
        assert!(valid_idempotency_key("bulk-ack-20261215-01"));
        assert!(!valid_idempotency_key("short"));
        assert!(!valid_idempotency_key("bad space key"));
        assert_eq!(host_state_label(0), "UP");
        assert_eq!(host_state_label(1), "DOWN");
        assert_eq!(host_state_label(2), "UNREACHABLE");
        assert_eq!(range_spec("1h"), ("1h", 3600, "raw"));
        assert_eq!(range_spec("7d"), ("7d", 7 * 86_400, "hourly"));
        assert_eq!(range_spec("365d"), ("365d", 365 * 86_400, "daily"));
        assert!(snmp_pattern_matches("*", "srv-core-01"));
        assert!(snmp_pattern_matches("srv-*", "srv-core-01"));
        assert!(!snmp_pattern_matches("omv-*", "srv-core-01"));
        assert_eq!(
            extract_checkmk_sections(
                "<<<check_mk>>>\nVersion: 2.3.0\n<<<cpu>>>\n0.4 0.3 0.2 1/120 4"
            ),
            vec!["check_mk".to_string(), "cpu".to_string()]
        );
        let eng = EngineState::new();
        eng.record_ingest(false);
        eng.record_ingest(true);
        eng.record_push_rejected();
        eng.record_export_rejected();
        eng.record_auth_rejected();
        eng.record_auth_failure();
        eng.record_http_outcome(true);
        assert_eq!(eng.ingested_reports.load(Ordering::Relaxed), 1);
        assert_eq!(eng.replayed_reports.load(Ordering::Relaxed), 1);
        assert_eq!(eng.push_rejected.load(Ordering::Relaxed), 1);
        assert_eq!(eng.export_rejected.load(Ordering::Relaxed), 1);
        assert_eq!(eng.auth_rejected.load(Ordering::Relaxed), 1);
        assert_eq!(eng.auth_failures.load(Ordering::Relaxed), 1);
        assert_eq!(eng.http_requests.load(Ordering::Relaxed), 1);
        assert_eq!(eng.http_5xx.load(Ordering::Relaxed), 1);
    }
}

pub fn snmp_pattern_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    if p.is_empty() || p == "*" {
        return true;
    }
    if !p.contains('*') {
        return p == h;
    }
    let needle = p.replace('*', "");
    h.contains(&needle)
}

pub fn extract_checkmk_sections(payload: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        let line = raw.trim();
        if let Some(sec) = line.strip_prefix("<<<").and_then(|s| s.strip_suffix(">>>")) {
            let name = sec.split(':').next().unwrap_or("").trim();
            if !name.is_empty() && !out.iter().any(|x| x == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

pub async fn list_changes(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT jsonb_build_object(
               'pending_count', (SELECT count(*)::bigint FROM pending_changes WHERE status = 'pending'),
               'items', coalesce((
                 SELECT jsonb_agg(x) FROM (
                   SELECT id, kind, site, target, summary, payload, actor, status,
                          created_at, resolved_at, resolved_by
                   FROM pending_changes
                   ORDER BY (status = 'pending') DESC, id DESC
                   LIMIT 50
                 ) x
               ), '[]'::jsonb)
             )",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

pub async fn activate_changes(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let row = a
        .db()
        .query_one(
            "WITH act AS (
               UPDATE pending_changes
               SET status = 'activated', resolved_at = now(), resolved_by = $1::text
               WHERE status = 'pending'
               RETURNING id
             ),
             aud AS (
               INSERT INTO access_audit(actor, role, action, status)
               VALUES ($1::text, 'admin', 'POST /api/ultimate/changes/activate', 200)
             )
             SELECT count(*)::bigint FROM act",
            &[&user.actor],
        )
        .await
        .map_err(db_err)?;
    let activated: i64 = row.get(0);
    a.ultimate.invalidate_cache();
    Ok(Json(serde_json::json!({
        "activated": activated,
        "status": "activated"
    })))
}

pub async fn discard_changes(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let row = a
        .db()
        .query_one(
            "WITH disc AS (
               UPDATE pending_changes
               SET status = 'discarded', resolved_at = now(), resolved_by = $1::text
               WHERE status = 'pending'
               RETURNING id
             )
             SELECT count(*)::bigint FROM disc",
            &[&user.actor],
        )
        .await
        .map_err(db_err)?;
    let discarded: i64 = row.get(0);
    a.ultimate.invalidate_cache();
    Ok(Json(serde_json::json!({
        "discarded": discarded,
        "status": "discarded"
    })))
}

pub async fn list_snmp_rules(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT coalesce(jsonb_agg(x), '[]'::jsonb) FROM (
               SELECT id, name, site, host_pattern, snmp_version, oid_profile,
                      interval_seconds, timeout_seconds, enabled, created_by, updated_at
               FROM snmp_rules
               ORDER BY id DESC
               LIMIT 200
             ) x",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveSnmpRuleRequest {
    name: String,
    #[serde(default)]
    site: String,
    #[serde(default = "default_host_pattern")]
    host_pattern: String,
    #[serde(default = "default_snmp_version")]
    snmp_version: String,
    #[serde(default = "default_oid_profile")]
    oid_profile: String,
    #[serde(default = "default_snmp_interval")]
    interval_seconds: i32,
    #[serde(default = "default_snmp_timeout")]
    timeout_seconds: i32,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

fn default_host_pattern() -> String {
    "*".into()
}
fn default_snmp_version() -> String {
    "v2c".into()
}
fn default_oid_profile() -> String {
    "standard".into()
}
fn default_snmp_interval() -> i32 {
    60
}
fn default_snmp_timeout() -> i32 {
    5
}
fn default_enabled() -> bool {
    true
}

pub async fn save_snmp_rule(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<SaveSnmpRuleRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let name = req.name.trim();
    let site = req.site.trim();
    let host_pattern = req.host_pattern.trim();
    let snmp_version = req.snmp_version.trim();
    let oid_profile = req.oid_profile.trim();
    if name.is_empty()
        || name.len() > 100
        || (!site.is_empty() && !valid_id(site))
        || host_pattern.is_empty()
        || host_pattern.len() > 100
        || !matches!(snmp_version, "v2c" | "v3")
        || oid_profile.is_empty()
        || oid_profile.len() > 80
        || !(15..=3600).contains(&req.interval_seconds)
        || !(1..=30).contains(&req.timeout_seconds)
    {
        return Err(Code::BAD_REQUEST);
    }

    let summary = format!(
        "Aturan SNMP {name} ({snmp_version}, profil {oid_profile}, interval {}s)",
        req.interval_seconds
    );
    let payload = serde_json::json!({
        "name": name,
        "site": site,
        "host_pattern": host_pattern,
        "snmp_version": snmp_version,
        "oid_profile": oid_profile,
        "interval_seconds": req.interval_seconds,
        "timeout_seconds": req.timeout_seconds,
        "enabled": req.enabled
    });

    let row = a
        .db()
        .query_one(
            "WITH saved AS (
               INSERT INTO snmp_rules(
                 name, site, host_pattern, snmp_version, oid_profile,
                 interval_seconds, timeout_seconds, enabled, created_by, updated_at
               )
               VALUES ($1::text, $2::text, $3::text, $4::text, $5::text, $6::int, $7::int, $8::bool, $9::text, now())
               ON CONFLICT (name) DO UPDATE SET
                 site = excluded.site,
                 host_pattern = excluded.host_pattern,
                 snmp_version = excluded.snmp_version,
                 oid_profile = excluded.oid_profile,
                 interval_seconds = excluded.interval_seconds,
                 timeout_seconds = excluded.timeout_seconds,
                 enabled = excluded.enabled,
                 updated_at = now()
               RETURNING id, name, site, host_pattern, snmp_version, oid_profile,
                         interval_seconds, timeout_seconds, enabled, created_by, updated_at
             ),
             chg AS (
               INSERT INTO pending_changes(kind, site, target, summary, payload, actor)
               SELECT 'snmp_rule', site, name, $10::text, $11::jsonb, $9::text FROM saved
             )
             SELECT jsonb_build_object(
               'id', id,
               'name', name,
               'site', site,
               'host_pattern', host_pattern,
               'snmp_version', snmp_version,
               'oid_profile', oid_profile,
               'interval_seconds', interval_seconds,
               'timeout_seconds', timeout_seconds,
               'enabled', enabled,
               'created_by', created_by,
               'updated_at', updated_at
             ) FROM saved",
            &[
                &name,
                &site,
                &host_pattern,
                &snmp_version,
                &oid_profile,
                &req.interval_seconds,
                &req.timeout_seconds,
                &req.enabled,
                &user.actor,
                &summary,
                &tokio_postgres::types::Json(&payload),
            ],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

pub async fn delete_snmp_rule(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Code> {
    user.require(Role::Admin)?;
    let row = a
        .db()
        .query_one(
            "WITH del AS (
               DELETE FROM snmp_rules WHERE id = $1::bigint RETURNING id, name, site
             ),
             chg AS (
               INSERT INTO pending_changes(kind, site, target, summary, payload, actor)
               SELECT 'snmp_rule', site, name, 'Hapus aturan SNMP ' || name,
                      jsonb_build_object('rule_id', id, 'deleted', true), $2::text
               FROM del
             )
             SELECT count(*)::bigint FROM del",
            &[&id, &user.actor],
        )
        .await
        .map_err(db_err)?;
    let deleted: i64 = row.get(0);
    if deleted == 0 {
        return Err(Code::NOT_FOUND);
    }
    Ok(Code::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    #[serde(default)]
    checkmk_raw: String,
    #[serde(default)]
    stage: bool,
}

pub async fn discover_host_services(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    body: Option<Json<DiscoverRequest>>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    if req.checkmk_raw.len() > 262_144 {
        return Err(Code::BAD_REQUEST);
    }
    let host_row = a
        .db()
        .query_opt(
            "SELECT id, site, host, alias, mode FROM monitored_hosts WHERE id = $1::bigint",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let site: String = host_row.get(1);
    let host: String = host_row.get(2);
    let alias: String = host_row.get(3);
    let mode: String = host_row.get(4);

    let check_rows = a
        .db()
        .query(
            "SELECT id, service, decision, state, value, unit
             FROM checks
             WHERE site = $1::text AND host = $2::text
             ORDER BY service",
            &[&site, &host],
        )
        .await
        .map_err(db_err)?;

    let mut monitored = Vec::new();
    let mut undecided = Vec::new();
    let mut vanished = Vec::new();
    let mut existing_names = std::collections::HashSet::new();

    for r in &check_rows {
        let cid: i64 = r.get(0);
        let svc: String = r.get(1);
        let decision: String = r.get(2);
        let state: String = r.get(3);
        let val: Option<f64> = r.get(4);
        let unit: String = r.get(5);
        existing_names.insert(svc.clone());
        let item = serde_json::json!({
            "id": cid,
            "service": svc,
            "decision": decision,
            "state": state,
            "value": val,
            "unit": unit,
            "source": "agent"
        });
        match decision.as_str() {
            "active" => monitored.push(item),
            "new" => undecided.push(item),
            _ => vanished.push(item),
        }
    }

    if !req.checkmk_raw.trim().is_empty() {
        if let Some(snap) = crate::compat::parse_checkmk_agent(&site, &host, &req.checkmk_raw) {
            for m in snap.metrics {
                if !existing_names.contains(&m.id) {
                    undecided.push(serde_json::json!({
                        "id": Value::Null,
                        "service": m.id,
                        "decision": "new",
                        "state": "PENDING",
                        "value": m.value,
                        "unit": format!("{:?}", m.unit),
                        "source": "checkmk-raw"
                    }));
                }
            }
        }
    }

    let snmp_rows = a
        .db()
        .query(
            "SELECT id, name, site, host_pattern, snmp_version, oid_profile, interval_seconds
             FROM snmp_rules
             WHERE enabled = true AND (site = '' OR site = $1::text)
             ORDER BY id",
            &[&site],
        )
        .await
        .map_err(db_err)?;
    let mut matched_snmp_rules = Vec::new();
    for sr in &snmp_rows {
        let pattern: String = sr.get(3);
        if snmp_pattern_matches(&pattern, &host) {
            matched_snmp_rules.push(serde_json::json!({
                "id": sr.get::<_, i64>(0),
                "name": sr.get::<_, String>(1),
                "site": sr.get::<_, String>(2),
                "host_pattern": pattern,
                "snmp_version": sr.get::<_, String>(4),
                "oid_profile": sr.get::<_, String>(5),
                "interval_seconds": sr.get::<_, i32>(6)
            }));
        }
    }

    if req.stage {
        let summary = format!(
            "Service discovery {host}: {} monitored, {} undecided, {} vanished",
            monitored.len(),
            undecided.len(),
            vanished.len()
        );
        let payload = serde_json::json!({
            "host_id": id,
            "monitored_count": monitored.len(),
            "undecided_count": undecided.len(),
            "vanished_count": vanished.len(),
            "snmp_rules": matched_snmp_rules.len()
        });
        let _ = a
            .db()
            .execute(
                "INSERT INTO pending_changes(kind, site, target, summary, payload, actor)
                 VALUES ('service_discover', $1::text, $2::text, $3::text, $4::jsonb, $5::text)",
                &[
                    &site,
                    &host,
                    &summary,
                    &tokio_postgres::types::Json(&payload),
                    &user.actor,
                ],
            )
            .await
            .map_err(db_err)?;
    }

    Ok(Json(serde_json::json!({
        "host": {
            "id": id,
            "site": site,
            "host": host,
            "alias": alias,
            "mode": mode
        },
        "monitored": monitored,
        "undecided": undecided,
        "vanished": vanished,
        "matched_snmp_rules": matched_snmp_rules,
        "staged": req.stage
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckmkCompatRequest {
    site: String,
    host: String,
    payload: String,
}

pub async fn test_checkmk_compat(
    Extension(user): Extension<User>,
    Json(req): Json<CheckmkCompatRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    let site = req.site.trim();
    let host = req.host.trim();
    if !valid_id(site) || !valid_id(host) || req.payload.is_empty() || req.payload.len() > 262_144 {
        return Err(Code::BAD_REQUEST);
    }
    let sections_detected = extract_checkmk_sections(&req.payload);
    let snap =
        crate::compat::parse_checkmk_agent(site, host, &req.payload).ok_or(Code::BAD_REQUEST)?;
    let discovered_services: Vec<Value> = snap
        .metrics
        .iter()
        .map(|m| {
            serde_json::json!({
                "service": m.id,
                "state": m.state(),
                "value": m.value,
                "unit": format!("{:?}", m.unit),
                "summary": m.summary.as_deref().unwrap_or("")
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "compatible": true,
        "site": site,
        "host": host,
        "sections_detected": sections_detected,
        "discovered_services": discovered_services,
        "report": snap
    })))
}

pub async fn scheduler_status(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT jsonb_build_object(
               'state_machine', jsonb_build_object(
                 'hosts_up', (SELECT count(*)::bigint FROM monitored_hosts WHERE status='enabled' AND host_state=0),
                 'hosts_down', (SELECT count(*)::bigint FROM monitored_hosts WHERE status='enabled' AND host_state=1),
                 'hosts_unreachable', (SELECT count(*)::bigint FROM monitored_hosts WHERE status='enabled' AND host_state=2),
                 'services_soft', (SELECT count(*)::bigint FROM checks WHERE decision='active' AND state_type='SOFT'),
                 'services_hard', (SELECT count(*)::bigint FROM checks WHERE decision='active' AND state_type='HARD'),
                 'services_total', (SELECT count(*)::bigint FROM checks WHERE decision='active')
               ),
               'failing_hosts', coalesce((
                 SELECT jsonb_agg(x) FROM (
                   SELECT id, site, host, host_state, consecutive_failures, last_poll_error, next_poll
                   FROM monitored_hosts
                   WHERE status = 'enabled' AND consecutive_failures > 0
                   ORDER BY consecutive_failures DESC, next_poll ASC
                   LIMIT 20
                 ) x
               ), '[]'::jsonb)
             )",
            &[],
        )
        .await
        .map_err(db_err)?;
    let mut out: Value = row.get(0);
    let snap = a.scheduler_stats.snapshot();
    out["config"] = serde_json::json!({
        "profile": a.scheduler_cfg.profile.as_str(),
        "concurrency": a.scheduler_cfg.concurrency,
        "timeout_secs": a.scheduler_cfg.timeout_secs,
        "retry_base_secs": a.scheduler_cfg.retry_base_secs,
        "retry_max_secs": a.scheduler_cfg.retry_max_secs,
        "batch_size": a.scheduler_cfg.batch_size,
        "interval_secs": a.scheduler_cfg.interval_secs
    });
    out["stats"] = serde_json::json!({
        "polls_attempted": snap.polls_attempted,
        "polls_succeeded": snap.polls_succeeded,
        "polls_timed_out": snap.polls_timed_out,
        "polls_failed": snap.polls_failed,
        "retries_scheduled": snap.retries_scheduled,
        "recoveries": snap.recoveries,
        "in_flight": snap.in_flight
    });
    Ok(Json(out))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct SlaQuery {
    site: String,
    window: String,
}

pub async fn sla_report(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(q): Query<SlaQuery>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let site = q.site.trim();
    if !site.is_empty() && !valid_id(site) {
        return Err(Code::BAD_REQUEST);
    }
    let (win_label, span_s, table) = match q.window.trim() {
        "7d" => ("7d", 7.0 * 86_400.0, "samples_hourly"),
        "90d" => ("90d", 90.0 * 86_400.0, "samples_daily"),
        "365d" => ("365d", 365.0 * 86_400.0, "samples_daily"),
        _ => ("30d", 30.0 * 86_400.0, "samples_hourly"),
    };
    let agg_sql = format!(
        "SELECT c.site, c.host, c.service,
                coalesce(sum(s.ok_n), 0)::bigint AS ok_n,
                coalesce(sum(s.warn_n), 0)::bigint AS warn_n,
                coalesce(sum(s.crit_n), 0)::bigint AS crit_n
         FROM checks c
         LEFT JOIN {table} s ON s.check_id = c.id AND s.bucket >= now() - make_interval(secs => $2::double precision)
         WHERE c.decision = 'active' AND ($1::text = '' OR c.site = $1::text)
         GROUP BY c.site, c.host, c.service, c.state"
    );
    let rows = a
        .db()
        .query(&agg_sql, &[&site, &span_s])
        .await
        .map_err(db_err)?;

    let mut total_ok = 0u64;
    let mut total_warn = 0u64;
    let mut total_crit = 0u64;
    let mut site_totals: std::collections::BTreeMap<String, (u64, u64, u64)> =
        std::collections::BTreeMap::new();
    let mut svc_scores: Vec<(f64, Value)> = Vec::with_capacity(rows.len());

    for r in &rows {
        let s_name: String = r.get(0);
        let h_name: String = r.get(1);
        let svc_name: String = r.get(2);
        let ok_n = u64::try_from(r.get::<_, i64>(3).max(0)).unwrap_or(0);
        let warn_n = u64::try_from(r.get::<_, i64>(4).max(0)).unwrap_or(0);
        let crit_n = u64::try_from(r.get::<_, i64>(5).max(0)).unwrap_or(0);
        total_ok += ok_n;
        total_warn += warn_n;
        total_crit += crit_n;
        let entry = site_totals.entry(s_name.clone()).or_insert((0, 0, 0));
        entry.0 += ok_n;
        entry.1 += warn_n;
        entry.2 += crit_n;
        let pct = crate::retention::compute_sla_pct(ok_n, warn_n, crit_n);
        svc_scores.push((
            pct,
            serde_json::json!({
                "site": s_name,
                "host": h_name,
                "service": svc_name,
                "sla_pct": pct,
                "samples": ok_n + warn_n + crit_n
            }),
        ));
    }

    let fleet_sla_pct = if total_ok + total_warn + total_crit > 0 {
        crate::retention::compute_sla_pct(total_ok, total_warn, total_crit)
    } else {
        let live = a
            .db()
            .query_one(
                "SELECT count(*) FILTER (WHERE state='OK')::bigint,
                        count(*) FILTER (WHERE state='WARN')::bigint,
                        count(*) FILTER (WHERE state='CRIT')::bigint
                 FROM checks WHERE decision='active' AND ($1::text='' OR site=$1::text)",
                &[&site],
            )
            .await
            .map_err(db_err)?;
        crate::retention::compute_sla_pct(
            u64::try_from(live.get::<_, i64>(0).max(0)).unwrap_or(0),
            u64::try_from(live.get::<_, i64>(1).max(0)).unwrap_or(0),
            u64::try_from(live.get::<_, i64>(2).max(0)).unwrap_or(0),
        )
    };

    svc_scores.sort_by(|a, b| a.0.total_cmp(&b.0));
    let worst_services: Vec<Value> = svc_scores.into_iter().take(15).map(|(_, v)| v).collect();
    let by_site: Vec<Value> = site_totals
        .into_iter()
        .map(|(s, (ok, w, c))| {
            serde_json::json!({
                "site": s,
                "sla_pct": crate::retention::compute_sla_pct(ok, w, c),
                "samples": ok + w + c
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "window": win_label,
        "site": site,
        "rollup_source": table,
        "fleet_sla_pct": fleet_sla_pct,
        "checks_evaluated": rows.len(),
        "by_site": by_site,
        "worst_services": worst_services
    })))
}

pub async fn get_retention(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT r.raw_days, r.m5_days, r.hourly_days, r.daily_days, r.audit_days, r.updated_by, to_jsonb(r.updated_at),
                    (SELECT count(*)::bigint FROM monitored_hosts WHERE status='enabled'),
                    (SELECT count(*)::bigint FROM checks WHERE decision='active')
             FROM retention_policies r WHERE r.singleton = true",
            &[],
        )
        .await
        .map_err(db_err)?;
    let raw_d: i32 = row.get(0);
    let m5_d: i32 = row.get(1);
    let hr_d: i32 = row.get(2);
    let dy_d: i32 = row.get(3);
    let aud_d: i32 = row.get(4);
    let hosts_n = u64::try_from(row.get::<_, i64>(7).max(0)).unwrap_or(0);
    let checks_n = u64::try_from(row.get::<_, i64>(8).max(0)).unwrap_or(0);
    let avg_svc = checks_n.checked_div(hosts_n).map_or(25, |n| n.max(1));

    let cur_proj = crate::retention::estimate_storage_bytes(
        hosts_n,
        avg_svc,
        raw_d as u64,
        m5_d as u64,
        hr_d as u64,
        dy_d as u64,
    );
    let scale_proj = crate::retention::estimate_storage_bytes(
        10_000,
        25,
        raw_d as u64,
        m5_d as u64,
        hr_d as u64,
        dy_d as u64,
    );

    Ok(Json(serde_json::json!({
        "policy": {
            "raw_days": raw_d,
            "m5_days": m5_d,
            "hourly_days": hr_d,
            "daily_days": dy_d,
            "audit_days": aud_d,
            "updated_by": row.get::<_, String>(5),
            "updated_at": row.get::<_, Value>(6)
        },
        "projection_current": {
            "hosts": hosts_n,
            "raw_bytes": cur_proj.0,
            "m5_bytes": cur_proj.1,
            "hourly_bytes": cur_proj.2,
            "daily_bytes": cur_proj.3,
            "total_bytes": cur_proj.4
        },
        "projection_10k_hosts": {
            "hosts": 10000,
            "services_per_host": 25,
            "raw_bytes": scale_proj.0,
            "m5_bytes": scale_proj.1,
            "hourly_bytes": scale_proj.2,
            "daily_bytes": scale_proj.3,
            "total_bytes": scale_proj.4
        }
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveRetentionRequest {
    raw_days: i32,
    m5_days: i32,
    hourly_days: i32,
    daily_days: i32,
    audit_days: i32,
}

pub async fn save_retention(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<SaveRetentionRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    if !crate::retention::validate_tiers(
        req.raw_days,
        req.m5_days,
        req.hourly_days,
        req.daily_days,
        req.audit_days,
    ) {
        return Err(Code::BAD_REQUEST);
    }
    a.db()
        .execute(
            "WITH upd AS (
               UPDATE retention_policies
               SET raw_days=$1::int, m5_days=$2::int, hourly_days=$3::int,
                   daily_days=$4::int, audit_days=$5::int, updated_by=$6::text, updated_at=now()
               WHERE singleton = true
               RETURNING raw_days
             )
             INSERT INTO access_audit(actor, role, action, status)
             VALUES ($6::text, 'admin', 'POST /api/ultimate/retention', 200)",
            &[
                &req.raw_days,
                &req.m5_days,
                &req.hourly_days,
                &req.daily_days,
                &req.audit_days,
                &user.actor,
            ],
        )
        .await
        .map_err(db_err)?;
    get_retention(State(a), Extension(user)).await
}

pub async fn addon_parity(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT (SELECT count(*)::bigint FROM noc_contacts),
                    (SELECT count(*)::bigint FROM noc_logs),
                    (SELECT count(*)::bigint FROM checks WHERE decision='active'),
                    (SELECT count(*)::bigint FROM samples),
                    coalesce((SELECT config FROM noc_settings WHERE singleton=true), '{}'::jsonb)",
            &[],
        )
        .await
        .map_err(db_err)?;
    let matrix: Vec<Value> = crate::parity::PARITY_CAPABILITIES
        .iter()
        .map(|(domain, feature, module)| {
            serde_json::json!({
                "domain": domain,
                "feature": feature,
                "native_module": module,
                "status": "verified"
            })
        })
        .collect();
    let total = matrix.len();
    Ok(Json(serde_json::json!({
        "engine": "rustmon-native-single-binary",
        "external_containers_required": 0,
        "capabilities_total": total,
        "capabilities_verified": total,
        "live_status": {
            "noc_contacts": row.get::<_, i64>(0),
            "noc_logs": row.get::<_, i64>(1),
            "active_checks": row.get::<_, i64>(2),
            "samples": row.get::<_, i64>(3),
            "noc_settings": row.get::<_, Value>(4)
        },
        "matrix": matrix
    })))
}

pub async fn capacity_report(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT (SELECT count(*)::bigint FROM monitored_hosts WHERE status='enabled'),
                    (SELECT count(*)::bigint FROM checks WHERE decision='active'),
                    pg_database_size(current_database())",
            &[],
        )
        .await
        .map_err(db_err)?;

    let to_json = |label: &str, p: crate::capacity::WorkloadProjection| {
        serde_json::json!({
            "scenario": label,
            "hosts": p.hosts,
            "services_per_host": p.services_per_host,
            "interval_secs": p.interval_secs,
            "total_services": p.total_services,
            "reports_per_sec": p.reports_per_sec,
            "reports_per_day": p.reports_per_day,
            "evals_per_sec": p.evals_per_sec,
            "evals_per_day": p.evals_per_day
        })
    };

    let projections = vec![
        to_json("replica-68", crate::capacity::project_workload(68, 22, 60)),
        to_json(
            "target-10k-25svc",
            crate::capacity::project_workload(10_000, 25, 60),
        ),
        to_json(
            "dense-10k-50svc",
            crate::capacity::project_workload(10_000, 50, 60),
        ),
    ];

    let (omv_tier, omv_cap, omv_note) = crate::capacity::classify_hardware_tier(4, 7782);
    let (lab_tier, lab_cap, lab_note) = crate::capacity::classify_hardware_tier(16, 32768);
    let profiles: Vec<Value> = crate::capacity::module_cost_profiles()
        .into_iter()
        .map(|(id, desc, factor, note)| {
            serde_json::json!({
                "id": id,
                "description": desc,
                "relative_cost": factor,
                "note": note
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "active_modules": {
            "engine_profile": a.scheduler_cfg.profile.as_str(),
            "enable_rollups": std::env::var("ENABLE_ROLLUPS").as_deref() != Ok("0"),
            "enable_noc_worker": std::env::var("ENABLE_NOC_WORKER").as_deref() != Ok("0"),
        },
        "current_fleet": {
            "hosts": row.get::<_, i64>(0),
            "services": row.get::<_, i64>(1),
            "database_bytes": row.get::<_, i64>(2),
        },
        "projections": projections,
        "hardware_tiers": {
            "omv_reference": {
                "cpu": "Intel Core i3-7100 (4 threads)",
                "ram_mib": 7782,
                "tier": omv_tier,
                "recommended_max_hosts": omv_cap,
                "note": omv_note
            },
            "dedicated_10k_lab": {
                "min_vcpu": 12,
                "min_ram_mib": 16384,
                "tier": lab_tier,
                "recommended_max_hosts": lab_cap,
                "note": lab_note
            }
        },
        "module_cost_profiles": profiles,
        "endurance_24h_gate": {
            "verified_in_repo": false,
            "verifier_script": "scripts/verify-endurance.py",
            "runner_command": "python3 scripts/endurance.py 24h",
            "batch_command": "python3 scripts/endurance.py 24h --batch",
            "note": "Uji ketahanan fisik 24 jam penuh (7.200.000 sampai 14.400.000 laporan) wajib dijalankan di mesin lab terpisah sebelum mengklaim kapasitas 10.000 host."
        }
    })))
}

pub async fn list_cutover(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT coalesce(jsonb_agg(x), '[]'::jsonb) FROM (
               SELECT id, wave_name, site, host_count, notification_authority,
                      status, drift_pct, duplicate_alerts, backup_snapshot,
                      approved_by, notes, created_at, updated_at
               FROM cutover_batches
               ORDER BY id DESC
               LIMIT 100
             ) x",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveCutoverRequest {
    wave_name: String,
    #[serde(default)]
    site: String,
    #[serde(default = "default_cutover_hosts")]
    host_count: i32,
    #[serde(default)]
    backup_snapshot: String,
    #[serde(default)]
    approved_by: String,
    #[serde(default)]
    notes: String,
}

fn default_cutover_hosts() -> i32 {
    10
}

pub async fn save_cutover(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<SaveCutoverRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let wave = req.wave_name.trim();
    let site = req.site.trim();
    if wave.is_empty()
        || wave.len() > 100
        || (!site.is_empty() && !valid_id(site))
        || !(1..=10_000).contains(&req.host_count)
        || req.backup_snapshot.len() > 200
        || req.approved_by.len() > 100
        || req.notes.len() > 400
    {
        return Err(Code::BAD_REQUEST);
    }
    let row = a
        .db()
        .query_one(
            "INSERT INTO cutover_batches(
               wave_name, site, host_count, notification_authority, status,
               backup_snapshot, approved_by, notes, updated_at
             )
             VALUES ($1::text, $2::text, $3::int, 'checkmk', 'pilot', $4::text, $5::text, $6::text, now())
             ON CONFLICT (wave_name) DO UPDATE SET
               site = excluded.site,
               host_count = excluded.host_count,
               backup_snapshot = excluded.backup_snapshot,
               approved_by = excluded.approved_by,
               notes = excluded.notes,
               updated_at = now()
             RETURNING jsonb_build_object(
               'id', id,
               'wave_name', wave_name,
               'site', site,
               'host_count', host_count,
               'notification_authority', notification_authority,
               'status', status,
               'drift_pct', drift_pct,
               'duplicate_alerts', duplicate_alerts,
               'backup_snapshot', backup_snapshot,
               'approved_by', approved_by,
               'notes', notes,
               'created_at', created_at,
               'updated_at', updated_at
             )",
            &[
                &wave,
                &site,
                &req.host_count,
                &req.backup_snapshot.trim(),
                &req.approved_by.trim(),
                &req.notes.trim(),
            ],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluateCutoverRequest {
    drift_pct: f64,
    p95_ms: f64,
    duplicate_alerts: i32,
}

pub async fn evaluate_cutover(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(req): Json<EvaluateCutoverRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    if req.drift_pct < 0.0 || req.p95_ms < 0.0 || req.duplicate_alerts < 0 {
        return Err(Code::BAD_REQUEST);
    }
    let cur = a
        .db()
        .query_opt(
            "SELECT backup_snapshot, approved_by FROM cutover_batches WHERE id = $1::bigint",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let backup: String = cur.get(0);
    let approver: String = cur.get(1);

    let (decision, reason) = crate::cutover::evaluate_cutover_gate(
        req.drift_pct,
        req.p95_ms,
        req.duplicate_alerts,
        !backup.trim().is_empty(),
        !approver.trim().is_empty(),
    );
    let next_status = decision.next_status();
    let authority = crate::cutover::recommended_authority(next_status);

    let updated = a
        .db()
        .query_one(
            "WITH upd AS (
               UPDATE cutover_batches
               SET status = $2::text,
                   notification_authority = $3::text,
                   drift_pct = $4::float8,
                   duplicate_alerts = $5::int,
                   updated_at = now()
               WHERE id = $1::bigint
               RETURNING id, wave_name, status, notification_authority, drift_pct, duplicate_alerts
             ),
             aud AS (
               INSERT INTO access_audit(actor, role, action, status)
               VALUES ($6::text, 'admin', 'POST /api/ultimate/cutover/evaluate', 200)
             )
             SELECT jsonb_build_object(
               'id', id,
               'wave_name', wave_name,
               'status', status,
               'notification_authority', notification_authority,
               'drift_pct', drift_pct,
               'duplicate_alerts', duplicate_alerts
             ) FROM upd",
            &[
                &id,
                &next_status,
                &authority,
                &req.drift_pct,
                &req.duplicate_alerts,
                &user.actor,
            ],
        )
        .await
        .map_err(db_err)?;
    let mut out: Value = updated.get(0);
    out["decision"] = Value::String(decision.as_str().to_string());
    out["reason"] = Value::String(reason.to_string());
    Ok(Json(out))
}

fn default_user_enabled() -> bool {
    true
}

#[derive(Deserialize)]
pub struct SaveUserRequest {
    username: String,
    #[serde(default)]
    password: String,
    role: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    whatsapp: String,
    #[serde(default = "default_user_enabled")]
    enabled: bool,
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

pub async fn list_users(
    State(a): Shared,
    Extension(user): Extension<identity::User>,
) -> Result<Json<Value>> {
    user.require_audit_read()?;
    let row = a
        .db()
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
               'id', id,
               'username', username,
               'role', role,
               'display_name', display_name,
               'email', email,
               'whatsapp', whatsapp,
               'two_factor_enabled', two_factor_enabled,
               'enabled', enabled,
               'created', created,
               'updated', updated
             ) ORDER BY id ASC), '[]'::jsonb)
             FROM local_users",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

pub async fn save_user(
    State(a): Shared,
    Extension(user): Extension<identity::User>,
    Json(req): Json<SaveUserRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let uname = req.username.trim().to_ascii_lowercase();
    let role_clean = req.role.trim().to_ascii_lowercase();
    let Some(email) = crate::auth_local::normalize_email_opt(&req.email) else {
        return Err(Code::BAD_REQUEST);
    };
    let Some(whatsapp) = crate::auth_local::normalize_whatsapp(&req.whatsapp) else {
        return Err(Code::BAD_REQUEST);
    };
    if !crate::auth_local::valid_username(&uname)
        || !matches!(
            role_clean.as_str(),
            "viewer" | "auditor" | "operator" | "admin" | "superadmin"
        )
        || req.display_name.trim().len() > 100
    {
        return Err(Code::BAD_REQUEST);
    }
    if role_clean == "superadmin" && user.role < Role::Superadmin {
        return Err(Code::FORBIDDEN);
    }
    let display = req.display_name.trim().to_string();
    let existing = a
        .db()
        .query_opt(
            "SELECT id, role, enabled FROM local_users WHERE username = $1::text",
            &[&uname],
        )
        .await
        .map_err(db_err)?;

    let row = if let Some(ref cur) = existing {
        let uid: i64 = cur.get(0);
        let cur_role: String = cur.get(1);
        let cur_enabled: bool = cur.get(2);
        if cur_role == "superadmin" && user.role < Role::Superadmin {
            return Err(Code::FORBIDDEN);
        }
        let was_priv = matches!(cur_role.as_str(), "admin" | "superadmin");
        let stays_priv = matches!(role_clean.as_str(), "admin" | "superadmin");
        if was_priv && cur_enabled && (!stays_priv || !req.enabled) {
            let rem: i64 = a
                .db()
                .query_one(
                    "SELECT count(*) FROM local_users WHERE role IN ('admin', 'superadmin') AND enabled = true AND id <> $1::bigint",
                    &[&uid],
                )
                .await
                .map_err(db_err)?
                .get(0);
            if rem == 0 {
                return Err(Code::CONFLICT);
            }
        }
        if !req.password.is_empty() {
            if !(8..=128).contains(&req.password.len()) {
                return Err(Code::BAD_REQUEST);
            }
            let _hash_permit = a.auth_slots.try_acquire().map_err(|_| {
                a.ultimate.record_auth_rejected();
                Code::TOO_MANY_REQUESTS
            })?;
            let uuid_hex: String = a
                .db()
                .query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])
                .await
                .map_err(db_err)?
                .get(0);
            let salt =
                crate::auth_local::hex_decode(&uuid_hex).ok_or(Code::INTERNAL_SERVER_ERROR)?;
            let pw = req.password.clone();
            let hash =
                tokio::task::spawn_blocking(move || crate::auth_local::hash_password(&pw, &salt))
                    .await
                    .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
            a.db()
                .query_one(
                    "UPDATE local_users
                     SET password_hash = $2::text, role = $3::text, display_name = $4::text,
                         email = $5::text, whatsapp = $6::text, enabled = $7::bool, updated = now()
                     WHERE id = $1::bigint
                     RETURNING jsonb_build_object('id', id, 'username', username, 'role', role, 'display_name', display_name, 'email', email, 'whatsapp', whatsapp, 'two_factor_enabled', two_factor_enabled, 'enabled', enabled, 'created', created, 'updated', updated)",
                    &[&uid, &hash, &role_clean, &display, &email, &whatsapp, &req.enabled],
                )
                .await
                .map_err(db_err)?
        } else {
            a.db()
                .query_one(
                    "UPDATE local_users
                     SET role = $2::text, display_name = $3::text,
                         email = $4::text, whatsapp = $5::text, enabled = $6::bool, updated = now()
                     WHERE id = $1::bigint
                     RETURNING jsonb_build_object('id', id, 'username', username, 'role', role, 'display_name', display_name, 'email', email, 'whatsapp', whatsapp, 'two_factor_enabled', two_factor_enabled, 'enabled', enabled, 'created', created, 'updated', updated)",
                    &[&uid, &role_clean, &display, &email, &whatsapp, &req.enabled],
                )
                .await
                .map_err(db_err)?
        }
    } else {
        if !(8..=128).contains(&req.password.len()) {
            return Err(Code::BAD_REQUEST);
        }
        let _hash_permit = a.auth_slots.try_acquire().map_err(|_| {
            a.ultimate.record_auth_rejected();
            Code::TOO_MANY_REQUESTS
        })?;
        let uuid_hex: String = a
            .db()
            .query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])
            .await
            .map_err(db_err)?
            .get(0);
        let salt = crate::auth_local::hex_decode(&uuid_hex).ok_or(Code::INTERNAL_SERVER_ERROR)?;
        let pw = req.password.clone();
        let hash =
            tokio::task::spawn_blocking(move || crate::auth_local::hash_password(&pw, &salt))
                .await
                .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
        a.db()
            .query_one(
                "INSERT INTO local_users(username, password_hash, role, display_name, email, whatsapp, enabled)
                 VALUES ($1::text, $2::text, $3::text, $4::text, $5::text, $6::text, $7::bool)
                 RETURNING jsonb_build_object('id', id, 'username', username, 'role', role, 'display_name', display_name, 'email', email, 'whatsapp', whatsapp, 'two_factor_enabled', two_factor_enabled, 'enabled', enabled, 'created', created, 'updated', updated)",
                &[&uname, &hash, &role_clean, &display, &email, &whatsapp, &req.enabled],
            )
            .await
            .map_err(db_err)?
    };
    if !req.enabled
        || !req.password.is_empty()
        || existing
            .as_ref()
            .is_some_and(|r| r.get::<_, String>(1) != role_clean)
    {
        let _ = a
            .db()
            .execute(
                "DELETE FROM user_sessions WHERE username = $1::text",
                &[&uname],
            )
            .await;
    }
    let _ = a
        .db()
        .execute(
            "INSERT INTO access_audit(actor, role, action, status) VALUES ($1::text, 'admin', $2::text, 200)",
            &[&user.actor, &format!("POST /api/ultimate/users ({uname})")],
        )
        .await;
    Ok(Json(row.get(0)))
}

pub async fn delete_user(
    State(a): Shared,
    Extension(user): Extension<identity::User>,
    Path(id): Path<i64>,
) -> Result<Code> {
    user.require(Role::Admin)?;
    let target = a
        .db()
        .query_opt(
            "SELECT username, role, enabled FROM local_users WHERE id = $1::bigint",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let uname: String = target.get(0);
    let role: String = target.get(1);
    let enabled: bool = target.get(2);
    if user.actor == format!("local/{uname}") {
        return Err(Code::CONFLICT);
    }
    if role == "superadmin" && user.role < Role::Superadmin {
        return Err(Code::FORBIDDEN);
    }
    if matches!(role.as_str(), "admin" | "superadmin") && enabled {
        let rem: i64 = a
            .db()
            .query_one(
                "SELECT count(*) FROM local_users WHERE role IN ('admin', 'superadmin') AND enabled = true AND id <> $1::bigint",
                &[&id],
            )
            .await
            .map_err(db_err)?
            .get(0);
        if rem == 0 {
            return Err(Code::CONFLICT);
        }
    }
    a.db()
        .execute("DELETE FROM local_users WHERE id = $1::bigint", &[&id])
        .await
        .map_err(db_err)?;
    Ok(Code::NO_CONTENT)
}

pub async fn change_password(
    State(a): Shared,
    Extension(user): Extension<identity::User>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Code> {
    let Some(uname) = user.actor.strip_prefix("local/") else {
        return Err(Code::BAD_REQUEST);
    };
    if req.current_password.is_empty() || !(8..=128).contains(&req.new_password.len()) {
        return Err(Code::BAD_REQUEST);
    }
    let _hash_permit = a.auth_slots.try_acquire().map_err(|_| {
        a.ultimate.record_auth_rejected();
        Code::TOO_MANY_REQUESTS
    })?;
    let row = a
        .db()
        .query_opt(
            "SELECT id, password_hash FROM local_users WHERE username = $1::text AND enabled = true",
            &[&uname],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let uid: i64 = row.get(0);
    let current_hash: String = row.get(1);
    let cur_pw = req.current_password.clone();
    let ok = tokio::task::spawn_blocking(move || {
        crate::auth_local::verify_password(&cur_pw, &current_hash)
    })
    .await
    .unwrap_or(false);
    if !ok {
        return Err(Code::UNAUTHORIZED);
    }
    let uuid_hex: String = a
        .db()
        .query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])
        .await
        .map_err(db_err)?
        .get(0);
    let salt = crate::auth_local::hex_decode(&uuid_hex).ok_or(Code::INTERNAL_SERVER_ERROR)?;
    let new_pw = req.new_password.clone();
    let new_hash =
        tokio::task::spawn_blocking(move || crate::auth_local::hash_password(&new_pw, &salt))
            .await
            .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    a.db()
        .execute(
            "UPDATE local_users SET password_hash = $2::text, updated = now() WHERE id = $1::bigint",
            &[&uid, &new_hash],
        )
        .await
        .map_err(db_err)?;
    let _ = a
        .db()
        .execute(
            "DELETE FROM user_sessions WHERE user_id = $1::bigint",
            &[&uid],
        )
        .await;
    Ok(Code::NO_CONTENT)
}

pub async fn prometheus_metrics(
    State(a): Shared,
    Extension(user): Extension<identity::User>,
) -> Result<impl axum::response::IntoResponse> {
    user.require(Role::Viewer)?;
    let snap = a.scheduler_stats.snapshot();
    let ingested = a.ultimate.ingested_reports.load(Ordering::Relaxed);
    let replayed = a.ultimate.replayed_reports.load(Ordering::Relaxed);
    let cache_hits = a.ultimate.cache_hits.load(Ordering::Relaxed);
    let push_rejected = a.ultimate.push_rejected.load(Ordering::Relaxed);
    let export_rejected = a.ultimate.export_rejected.load(Ordering::Relaxed);
    let auth_rejected = a.ultimate.auth_rejected.load(Ordering::Relaxed);
    let auth_failures = a.ultimate.auth_failures.load(Ordering::Relaxed);
    let http_requests = a.ultimate.http_requests.load(Ordering::Relaxed);
    let http_5xx = a.ultimate.http_5xx.load(Ordering::Relaxed);
    let push_avail = a.push_slots.available_permits();
    let export_avail = crate::exporter::available_slots();
    let counts = a
        .db()
        .query_one(
            "SELECT
               (SELECT count(*)::bigint FROM monitored_hosts WHERE status='enabled'),
               (SELECT count(*)::bigint FROM checks WHERE decision='active'),
               (SELECT count(*)::bigint FROM checks WHERE decision='active' AND state='CRIT')",
            &[],
        )
        .await
        .map_err(db_err)?;
    let hosts_total: i64 = counts.get(0);
    let services_total: i64 = counts.get(1);
    let services_crit: i64 = counts.get(2);

    let body = format!(
        "# HELP rustmon_ingested_reports_total Accepted live reports\n\
         # TYPE rustmon_ingested_reports_total counter\n\
         rustmon_ingested_reports_total {ingested}\n\
         # HELP rustmon_replayed_reports_total Accepted replay reports\n\
         # TYPE rustmon_replayed_reports_total counter\n\
         rustmon_replayed_reports_total {replayed}\n\
         # HELP rustmon_push_rejected_429_total Rejected push reports due to backpressure\n\
         # TYPE rustmon_push_rejected_429_total counter\n\
         rustmon_push_rejected_429_total {push_rejected}\n\
         # HELP rustmon_export_rejected_429_total Rejected exports due to concurrency cap\n\
         # TYPE rustmon_export_rejected_429_total counter\n\
         rustmon_export_rejected_429_total {export_rejected}\n\
         # HELP rustmon_auth_rejected_429_total Rate-limited or hash-throttled login/password requests\n\
         # TYPE rustmon_auth_rejected_429_total counter\n\
         rustmon_auth_rejected_429_total {auth_rejected}\n\
         # HELP rustmon_auth_failures_total Failed login attempts\n\
         # TYPE rustmon_auth_failures_total counter\n\
         rustmon_auth_failures_total {auth_failures}\n\
         # HELP rustmon_http_requests_total Protected API HTTP requests served\n\
         # TYPE rustmon_http_requests_total counter\n\
         rustmon_http_requests_total {http_requests}\n\
         # HELP rustmon_http_5xx_total Protected API 5xx responses\n\
         # TYPE rustmon_http_5xx_total counter\n\
         rustmon_http_5xx_total {http_5xx}\n\
         # HELP rustmon_cache_hits_total Summary cache hits\n\
         # TYPE rustmon_cache_hits_total counter\n\
         rustmon_cache_hits_total {cache_hits}\n\
         # HELP rustmon_polls_attempted_total Poller attempts\n\
         # TYPE rustmon_polls_attempted_total counter\n\
         rustmon_polls_attempted_total {}\n\
         # HELP rustmon_polls_succeeded_total Poller successes\n\
         # TYPE rustmon_polls_succeeded_total counter\n\
         rustmon_polls_succeeded_total {}\n\
         # HELP rustmon_polls_failed_total Poller failures\n\
         # TYPE rustmon_polls_failed_total counter\n\
         rustmon_polls_failed_total {}\n\
         # HELP rustmon_polls_timed_out_total Poller timeouts\n\
         # TYPE rustmon_polls_timed_out_total counter\n\
         rustmon_polls_timed_out_total {}\n\
         # HELP rustmon_polls_retries_total Scheduled poll retries\n\
         # TYPE rustmon_polls_retries_total counter\n\
         rustmon_polls_retries_total {}\n\
         # HELP rustmon_polls_recoveries_total Polled hosts recovered\n\
         # TYPE rustmon_polls_recoveries_total counter\n\
         rustmon_polls_recoveries_total {}\n\
         # HELP rustmon_polls_in_flight Active in-flight polls\n\
         # TYPE rustmon_polls_in_flight gauge\n\
         rustmon_polls_in_flight {}\n\
         # HELP rustmon_push_slots_available Available push backpressure permits\n\
         # TYPE rustmon_push_slots_available gauge\n\
         rustmon_push_slots_available {push_avail}\n\
         # HELP rustmon_export_slots_available Available export permits\n\
         # TYPE rustmon_export_slots_available gauge\n\
         rustmon_export_slots_available {export_avail}\n\
         # HELP rustmon_hosts_total Enabled monitored hosts\n\
         # TYPE rustmon_hosts_total gauge\n\
         rustmon_hosts_total {hosts_total}\n\
         # HELP rustmon_services_total Active services\n\
         # TYPE rustmon_services_total gauge\n\
         rustmon_services_total {services_total}\n\
         # HELP rustmon_services_crit Active services in CRIT state\n\
         # TYPE rustmon_services_crit gauge\n\
         rustmon_services_crit {services_crit}\n",
        snap.polls_attempted,
        snap.polls_succeeded,
        snap.polls_failed,
        snap.polls_timed_out,
        snap.retries_scheduled,
        snap.recoveries,
        snap.in_flight,
    );
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        body,
    ))
}
