use super::*;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{body::Bytes, Request};
use hyper_util::rt::TokioIo;
use rustmon::valid_id;
use std::collections::HashMap;
use tokio::{net::TcpStream, time::timeout};

pub struct Pull {
    targets: HashMap<String, String>,
    token: String,
    slots: Arc<tokio::sync::Semaphore>,
}

impl Pull {
    pub fn load() -> Self {
        let mut targets = HashMap::new();
        for pair in std::env::var("PULL_TARGETS")
            .unwrap_or_default()
            .split(',')
            .filter(|s| !s.is_empty())
        {
            let (name, addr) = pair
                .split_once('=')
                .expect("expected site/host=address:port");
            let (site, host) = name.split_once('/').expect("expected site/host");
            if let Some((is_mtls, endpoint)) = addr
                .strip_prefix("snmpv3:")
                .map(|e| (false, e))
                .or_else(|| addr.strip_prefix("cmk:").map(|e| (false, e)))
                .or_else(|| addr.strip_prefix("cmk-mtls:").map(|e| (true, e)))
            {
                let valid_ep = if is_mtls {
                    crate::cmk_mtls::parse_mtls_endpoint(endpoint).is_some()
                } else {
                    snmp::allowed(endpoint)
                };
                assert!(
                    valid_id(site)
                        && valid_id(host)
                        && !matches!(site, "." | "..")
                        && !matches!(host, "." | "..")
                        && valid_ep,
                    "invalid lab device"
                );
                assert!(
                    targets.insert(name.into(), addr.into()).is_none(),
                    "duplicate pull target"
                );
                continue;
            }
            let (node, port) = addr.split_once(':').expect("expected address:port");
            assert!(
                valid_id(site)
                    && valid_id(host)
                    && valid_id(node)
                    && port.parse::<u16>().is_ok_and(|n| n > 0),
                "invalid pull configuration"
            );
            assert!(
                targets.insert(name.into(), addr.into()).is_none(),
                "duplicate pull target"
            );
        }
        let token = if targets.values().all(|v: &String| {
            v.starts_with("snmpv3:") || v.starts_with("cmk:") || v.starts_with("cmk-mtls:")
        }) {
            String::new()
        } else {
            secret("PULL_TOKEN")
        };
        let cfg = scheduler::SchedulerConfig::from_env();
        Self {
            targets,
            token,
            slots: Arc::new(tokio::sync::Semaphore::new(cfg.concurrency)),
        }
    }
    pub fn verify_separation(&self, agent: &str, admin: &str) {
        assert!(
            self.token != agent && self.token != admin,
            "use a separate pull token"
        );
    }
    pub fn target(&self, site: &str, host: &str) -> Option<&String> {
        self.targets.get(&format!("{site}/{host}"))
    }
    pub fn has_mtls_targets(&self) -> bool {
        self.targets.values().any(|v| v.starts_with("cmk-mtls:"))
    }
}

async fn fetch(addr: &str, key: &str) -> Option<Snapshot> {
    let io = TokioIo::new(TcpStream::connect(addr).await.ok()?);
    let (mut client, connection) = hyper::client::conn::http1::handshake(io).await.ok()?;
    tokio::spawn(async move {
        let _ = timeout(Duration::from_secs(10), connection).await;
    });
    let req = Request::get("/v1/report")
        .header("host", addr)
        .header("connection", "close")
        .header("authorization", format!("Bearer {key}"))
        .body(Empty::<Bytes>::new())
        .ok()?;
    let res = client.send_request(req).await.ok()?;
    if res.status() != Code::OK {
        return None;
    }
    let bytes = Limited::new(res.into_body(), 16384)
        .collect()
        .await
        .ok()?
        .to_bytes();
    serde_json::from_slice::<WireReport>(&bytes)
        .ok()?
        .normalize()
}
pub async fn store(
    a: Arc<App>,
    r: Snapshot,
    rev: Option<i64>,
    stamp: Option<i64>,
    replay: bool,
) -> Result<Code> {
    if !r.valid() {
        return Err(Code::BAD_REQUEST);
    }
    let permit = if rev.is_none() {
        Some(a.push_slots.clone().try_acquire_owned().map_err(|_| {
            a.ultimate.record_push_rejected();
            Code::TOO_MANY_REQUESTS
        })?)
    } else {
        None
    };
    let complete = r.complete;
    let site = r.site;
    let host = r.host;
    let names: Vec<String> = r.metrics.iter().map(|m| m.id.clone()).collect();
    let vals: Vec<Option<f64>> = r.metrics.iter().map(|m| m.value).collect();
    let states: Vec<String> = r.metrics.iter().map(|m| m.state().to_string()).collect();
    let units: Vec<String> = r
        .metrics
        .iter()
        .map(|m| m.unit.symbol().to_string())
        .collect();
    let summaries: Vec<String> = r
        .metrics
        .iter()
        .map(|m| m.summary.clone().unwrap_or_default())
        .collect();
    let perfdatas: Vec<String> = r
        .metrics
        .iter()
        .map(|m| m.perfdata.clone().unwrap_or_default())
        .collect();
    let inv_json = r.inventory.map(tokio_postgres::types::Json);
    let mode = if rev.is_some() { "pull" } else { "push" };

    // Keep push permit held until PostgreSQL finishes even if the client disconnects early.
    let task = tokio::spawn(async move {
        let _held = permit;
        let writer = a.writers.next();
        if replay {
            let ok: bool = writer
                .db
                .query_one(
                    &writer.replay,
                    &[&site, &host, &names, &vals, &units, &stamp],
                )
                .await
                .map_err(db_err)?
                .get(0);
            return if ok {
                a.ultimate.record_ingest(true);
                Ok(Code::NO_CONTENT)
            } else {
                Err(Code::CONFLICT)
            };
        }
        let ok: bool = writer
            .db
            .query_one(
                &writer.report,
                &[
                    &site, &host, &names, &vals, &states, &mode, &rev, &complete, &units, &stamp,
                    &inv_json, &summaries, &perfdatas,
                ],
            )
            .await
            .map_err(db_err)?
            .get(0);
        if ok {
            a.ultimate.record_ingest(false);
            Ok(Code::NO_CONTENT)
        } else {
            Err(Code::CONFLICT)
        }
    });
    task.await.map_err(|_| Code::SERVICE_UNAVAILABLE)?
}
struct InFlightGuard<'a>(&'a scheduler::SchedulerStats);
impl<'a> Drop for InFlightGuard<'a> {
    fn drop(&mut self) {
        self.0.dec_in_flight();
    }
}

fn default_agent_type() -> String {
    "rustmon".to_string()
}

pub fn validate_and_normalize_pull(agent_type: &str, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(String::new());
    }
    match agent_type {
        "cmk" => {
            let ep = if trimmed.contains(':') {
                trimmed.to_string()
            } else {
                format!("{trimmed}:6556")
            };
            snmp::allowed(&ep).then_some(ep)
        }
        "cmk-mtls" => {
            let (addr_part, uuid_part) = match trimmed.split_once('#') {
                Some((a, u)) => (a.trim(), Some(u.trim())),
                None => (trimmed, None),
            };
            let addr_norm = if addr_part.contains(':') {
                addr_part.to_string()
            } else {
                format!("{addr_part}:6556")
            };
            let ep = match uuid_part {
                Some(u) if !u.is_empty() => format!("{addr_norm}#{u}"),
                _ => addr_norm,
            };
            crate::cmk_mtls::parse_mtls_endpoint(&ep)
                .is_some()
                .then_some(ep)
        }
        "snmpv3" => {
            let ep = if trimmed.contains(':') {
                trimmed.to_string()
            } else {
                format!("{trimmed}:161")
            };
            snmp::allowed(&ep).then_some(ep)
        }
        "rustmon" => {
            let ep = if trimmed.contains(':') {
                trimmed.to_string()
            } else {
                format!("{trimmed}:9876")
            };
            let (node, port) = ep.split_once(':')?;
            (valid_id(node) && port.parse::<u16>().is_ok_and(|p| p > 0)).then_some(ep)
        }
        _ => None,
    }
}

fn format_pull_target(agent_type: &str, pull_address: &str) -> Option<String> {
    let ep = validate_and_normalize_pull(agent_type, pull_address)?;
    if ep.is_empty() {
        return None;
    }
    Some(match agent_type {
        "cmk" => format!("cmk:{ep}"),
        "cmk-mtls" => format!("cmk-mtls:{ep}"),
        "snmpv3" => format!("snmpv3:{ep}"),
        _ => ep,
    })
}

async fn save_full_inventory(a: &App, site: &str, host: &str, inv: Value) {
    if !inv.is_object() {
        return;
    }
    let Ok(serialized) = serde_json::to_string(&inv) else {
        return;
    };
    if serialized.len() > 250_000 {
        return;
    }
    let _ = a
        .writers
        .next()
        .db
        .execute(
            "UPDATE monitored_hosts
             SET hw_sw_inventory = $3::jsonb, inventory_updated_at = statement_timestamp()
             WHERE site = $1 AND host = $2",
            &[&site, &host, &tokio_postgres::types::Json(inv)],
        )
        .await;
}

async fn collect(
    a: Arc<App>,
    site: &str,
    host: &str,
    revision: i64,
    target_override: Option<String>,
) -> Result<Code> {
    let addr = target_override
        .or_else(|| a.pull.target(site, host).cloned())
        .ok_or(Code::UNPROCESSABLE_ENTITY)?;
    a.scheduler_stats.inc_attempted();
    a.scheduler_stats.inc_in_flight();
    let _guard = InFlightGuard(&a.scheduler_stats);
    let wait = Duration::from_secs(a.scheduler_cfg.timeout_secs);
    let outcome = match timeout(wait, async {
        if let Some(endpoint) = addr.strip_prefix("snmpv3:") {
            snmp::snapshot(site, host, endpoint)
                .await
                .map(|s| (s, None))
                .ok_or_else(|| "snmpv3 poll gagal".to_string())
        } else if let Some(endpoint) = addr.strip_prefix("cmk-mtls:") {
            crate::cmk_mtls::pull_checkmk_mtls_full(site, host, endpoint, &a.agent_receiver).await
        } else if let Some(endpoint) = addr.strip_prefix("cmk:") {
            compat::pull_checkmk_full(site, host, endpoint).await
        } else {
            fetch(&addr, &a.pull.token)
                .await
                .map(|s| (s, None))
                .ok_or_else(|| "rustmon pull gagal".to_string())
        }
    })
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            rustmon::log_event("WARN", "pull", &format!("collect {site}/{host}: {err}"));
            a.scheduler_stats.inc_failed();
            return Err(Code::BAD_GATEWAY);
        }
        Err(_) => {
            a.scheduler_stats.inc_timed_out();
            a.scheduler_stats.inc_failed();
            return Err(Code::GATEWAY_TIMEOUT);
        }
    };
    let (report, rich_inv) = outcome;
    if report.site != site || report.host != host || !report.valid() {
        a.scheduler_stats.inc_failed();
        return Err(Code::BAD_GATEWAY);
    }
    let res = store(a.clone(), report, Some(revision), None, false).await;
    if res.is_ok() {
        if let Some(inv) = rich_inv {
            save_full_inventory(&a, site, host, inv).await;
        }
        a.scheduler_stats.inc_succeeded();
    } else {
        a.scheduler_stats.inc_failed();
    }
    res
}
pub async fn schedule(a: Arc<App>, name: String) {
    let targets: Vec<_> = a.pull.targets.keys().cloned().collect();
    let allow_db = std::env::var("POLL_ROLE").unwrap_or_else(|_| "embedded".into()) != "worker";
    let mut sites: Vec<_> = targets
        .iter()
        .filter_map(|k| k.split_once('/').map(|v| v.0))
        .collect();
    sites.sort_unstable();
    sites.dedup();
    let (mut good, mut bad) = (0i64, 0i64);
    let batch_limit = i32::try_from(a.scheduler_cfg.batch_size).unwrap_or(48);
    let base_interval = i32::try_from(a.scheduler_cfg.interval_secs).unwrap_or(60);
    loop {
        if let Err(e)=a.db().execute("INSERT INTO poll_workers(name,sites,heartbeat,succeeded,failed)
          VALUES($1,$2,now(),$3,$4) ON CONFLICT(name) DO UPDATE SET sites=excluded.sites,heartbeat=now(),
          succeeded=poll_workers.succeeded+excluded.succeeded,failed=poll_workers.failed+excluded.failed",
          &[&name,&sites,&good,&bad]).await{
            db_err(e);
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue
        }
        (good, bad) = (0, 0);
        let rows = match a
            .db()
            .query(
                include_str!("claim.sql"),
                &[&targets, &batch_limit, &base_interval, &allow_db],
            )
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                db_err(e);
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let full = rows.len() == a.scheduler_cfg.batch_size;
        let mut tasks = tokio::task::JoinSet::new();
        for row in rows {
            let a = a.clone();
            tasks.spawn(async move {
                let _permit = a.pull.slots.clone().acquire_owned().await.unwrap();
                let host_id: i64 = row.get(0);
                let site: String = row.get(1);
                let host: String = row.get(2);
                let revision: i64 = row.get(3);
                let prev_failures: i32 = row.get(4);
                let agent_type: String = row.get(5);
                let pull_address: String = row.get(6);
                let target_override = format_pull_target(&agent_type, &pull_address);
                match collect(a.clone(), &site, &host, revision, target_override).await {
                    Ok(_) => {
                        if prev_failures > 0 {
                            let _ = a
                                .db()
                                .execute(
                                    "UPDATE monitored_hosts SET consecutive_failures = 0, last_poll_error = '' WHERE id = $1::bigint",
                                    &[&host_id],
                                )
                                .await;
                            a.scheduler_stats.inc_recoveries();
                        }
                        true
                    }
                    Err(e) => {
                        let next_fail = prev_failures.saturating_add(1).min(1000);
                        let backoff = scheduler::next_retry_secs(
                            next_fail as u32,
                            a.scheduler_cfg.retry_base_secs,
                            a.scheduler_cfg.retry_max_secs,
                            host_id,
                        ) as f64;
                        let err_msg: String = format!("{e}").chars().take(240).collect();
                        rustmon::log_event("WARN", "pull", &format!("pull {site}/{host} fail #{next_fail}: {err_msg} (retry {backoff}s)"));
                        let _ = a
                            .db()
                            .execute(
                                "UPDATE monitored_hosts
                                 SET consecutive_failures = $2::int,
                                     last_poll_error = $3::text,
                                     next_poll = now() + make_interval(secs => $4::float8)
                                 WHERE id = $1::bigint",
                                &[&host_id, &next_fail, &err_msg, &backoff],
                            )
                            .await;
                        a.scheduler_stats.inc_retries();
                        false
                    }
                }
            });
        }
        while let Some(done) = tasks.join_next().await {
            if matches!(done, Ok(true)) {
                good += 1
            } else {
                bad += 1
            }
        }
        if !full && good + bad == 0 {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}
pub async fn workers(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row=a.db().query_one("SELECT coalesce(jsonb_agg(to_jsonb(w)||jsonb_build_object('online',heartbeat>now()-interval '45 seconds') ORDER BY name),'[]') FROM poll_workers w",&[]).await.map_err(db_err)?;
    Ok(Json(row.get(0)))
}

#[derive(Deserialize)]
pub struct Config {
    site: String,
    host: String,
    alias: String,
    mode: String,
    status: String,
    #[serde(default)]
    parent_host: String,
    #[serde(default = "default_agent_type")]
    agent_type: String,
    #[serde(default)]
    pull_address: String,
    id: Option<i64>,
    revision: Option<i64>,
}
pub async fn save(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(c): Json<Config>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    if !valid_id(&c.site)
        || !valid_id(&c.host)
        || c.alias.len() > 200
        || !matches!(c.mode.as_str(), "pull" | "push" | "hybrid")
        || !matches!(c.status.as_str(), "enabled" | "paused" | "archived")
        || (!c.parent_host.is_empty() && (!valid_id(&c.parent_host) || c.parent_host == c.host))
        || !matches!(
            c.agent_type.as_str(),
            "rustmon" | "cmk" | "cmk-mtls" | "snmpv3"
        )
    {
        return Err(Code::BAD_REQUEST);
    }
    let normalized_pull =
        validate_and_normalize_pull(&c.agent_type, &c.pull_address).ok_or(Code::BAD_REQUEST)?;
    if c.mode != "push" && c.status == "enabled" {
        let has_db_target = !normalized_pull.is_empty();
        let has_env_target = a.pull.target(&c.site, &c.host).is_some();
        if !has_db_target && !has_env_target {
            return Err(Code::UNPROCESSABLE_ENTITY);
        }
        if has_db_target && c.agent_type == "rustmon" && a.pull.token.is_empty() {
            return Err(Code::UNPROCESSABLE_ENTITY);
        }
    }
    let row = if let Some(id) = c.id {
        let rev = c.revision.ok_or(Code::BAD_REQUEST)?;
        a.db()
            .query_opt(
                "WITH prev AS (
                    SELECT id, site, host, revision, alias, mode, status, parent_host
                    FROM monitored_hosts
                    WHERE site = $1 AND host = $2 AND id = $6 AND revision = $7
                    FOR UPDATE
                 ),
                 hist AS (
                    INSERT INTO host_config_history(host_id, site, host, revision, alias, mode, status, parent_host, actor)
                    SELECT id, site, host, revision, alias, mode, status, parent_host, $9::text
                    FROM prev
                    ON CONFLICT (host_id, revision) DO NOTHING
                 ),
                 pruned AS (
                    DELETE FROM host_config_history
                    WHERE host_id = $6
                      AND id NOT IN (
                        SELECT id FROM host_config_history
                        WHERE host_id = $6
                        ORDER BY revision DESC
                        LIMIT 19
                      )
                 ),
                 upd AS (
                    UPDATE monitored_hosts h
                    SET alias = $3, mode = $4, status = $5, parent_host = $8,
                        agent_type = $10, pull_address = $11, revision = h.revision + 1
                    FROM prev p
                    WHERE h.id = p.id
                    RETURNING h.*
                 )
                 SELECT to_jsonb(upd) FROM upd",
                &[
                    &c.site,
                    &c.host,
                    &c.alias,
                    &c.mode,
                    &c.status,
                    &id,
                    &rev,
                    &c.parent_host,
                    &user.actor,
                    &c.agent_type,
                    &normalized_pull,
                ],
            )
            .await
    } else {
        a.db()
            .query_opt(
                "INSERT INTO monitored_hosts(site,host,alias,mode,status,parent_host,agent_type,pull_address)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8)
                 ON CONFLICT DO NOTHING RETURNING to_jsonb(monitored_hosts)",
                &[
                    &c.site,
                    &c.host,
                    &c.alias,
                    &c.mode,
                    &c.status,
                    &c.parent_host,
                    &c.agent_type,
                    &normalized_pull,
                ],
            )
            .await
    }
    .map_err(db_err)?
    .ok_or(Code::CONFLICT)?;
    a.ultimate.invalidate_cache();
    Ok(Json(row.get(0)))
}

pub async fn delete_host(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let row = a
        .writers
        .next()
        .db
        .query_opt(
            "WITH target AS (
               SELECT id, site, host FROM monitored_hosts WHERE id = $1::bigint FOR UPDATE
             ),
             chk AS (
               SELECT id FROM checks WHERE (site, host) IN (SELECT site, host FROM target)
             ),
             del_notif AS (DELETE FROM notifications WHERE check_id IN (SELECT id FROM chk)),
             del_ev AS (DELETE FROM events WHERE check_id IN (SELECT id FROM chk)),
             del_smp AS (DELETE FROM samples WHERE check_id IN (SELECT id FROM chk)),
             del_dt AS (DELETE FROM downtimes WHERE (site, host) IN (SELECT site, host FROM target)),
             del_chk AS (DELETE FROM checks WHERE id IN (SELECT id FROM chk)),
             del_host AS (
               DELETE FROM monitored_hosts
               WHERE id IN (SELECT id FROM target)
               RETURNING id, site, host
             )
             SELECT id, site, host FROM del_host",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    a.ultimate.invalidate_cache();
    Ok(Json(serde_json::json!({
        "deleted": true,
        "id": row.get::<_, i64>(0),
        "site": row.get::<_, String>(1),
        "host": row.get::<_, String>(2),
    })))
}

#[derive(Deserialize)]
pub struct HostImportItem {
    site: String,
    host: String,
    #[serde(default)]
    alias: String,
    #[serde(default)]
    parent_host: String,
    #[serde(default = "default_import_mode")]
    mode: String,
    #[serde(default = "default_import_agent_type")]
    agent_type: String,
    #[serde(default)]
    pull_address: String,
    #[serde(default = "default_import_status")]
    status: String,
}
fn default_import_mode() -> String {
    "pull".to_string()
}
fn default_import_agent_type() -> String {
    "cmk-mtls".to_string()
}
fn default_import_status() -> String {
    "enabled".to_string()
}

#[derive(Deserialize)]
pub struct HostImportRequest {
    hosts: Vec<HostImportItem>,
}

pub async fn import_hosts(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<HostImportRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    if req.hosts.is_empty() || req.hosts.len() > 500 {
        return Err(Code::BAD_REQUEST);
    }
    let mut imported = 0usize;
    let mut updated = 0usize;
    let mut errors: Vec<Value> = Vec::new();
    let writer = a.writers.next();
    for (idx, it) in req.hosts.iter().enumerate() {
        let site = it.site.trim();
        let host = it.host.trim();
        let alias = it.alias.trim();
        let parent_host = it.parent_host.trim();
        let mode = it.mode.trim();
        let agent_type = it.agent_type.trim();
        let status = it.status.trim();
        let fail = |msg: &str, errs: &mut Vec<Value>| {
            errs.push(serde_json::json!({ "row": idx + 1, "host": host, "error": msg }));
        };
        if !valid_id(site) || !valid_id(host) {
            fail(
                "Site/Host name tidak valid (ASCII huruf, angka, ., _, -)",
                &mut errors,
            );
            continue;
        }
        if alias.len() > 200 {
            fail("Alias maksimal 200 karakter", &mut errors);
            continue;
        }
        if !parent_host.is_empty() && (!valid_id(parent_host) || parent_host == host) {
            fail("Parent host tidak valid", &mut errors);
            continue;
        }
        if !matches!(mode, "push" | "pull" | "hybrid")
            || !matches!(status, "enabled" | "paused" | "archived")
            || !matches!(agent_type, "rustmon" | "cmk" | "cmk-mtls" | "snmpv3")
        {
            fail("mode/status/agent_type tidak valid", &mut errors);
            continue;
        }
        let Some(norm_pull) = validate_and_normalize_pull(agent_type, &it.pull_address) else {
            fail(
                "IPv4 / Host:Port tidak valid (BMS/CMK/SNMPv3 wajib IP privat LAN)",
                &mut errors,
            );
            continue;
        };
        if mode != "push" && status == "enabled" && norm_pull.is_empty() {
            fail(
                "IPv4 / Host:Port wajib diisi untuk mode pull/hybrid",
                &mut errors,
            );
            continue;
        }
        let row = writer
            .db
            .query_one(
                "INSERT INTO monitored_hosts(site, host, alias, mode, status, parent_host, agent_type, pull_address)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (site, host) DO UPDATE SET
                   alias = CASE WHEN EXCLUDED.alias <> '' THEN EXCLUDED.alias ELSE monitored_hosts.alias END,
                   parent_host = CASE WHEN EXCLUDED.parent_host <> '' THEN EXCLUDED.parent_host ELSE monitored_hosts.parent_host END,
                   mode = EXCLUDED.mode,
                   status = EXCLUDED.status,
                   agent_type = EXCLUDED.agent_type,
                   pull_address = CASE WHEN EXCLUDED.pull_address <> '' THEN EXCLUDED.pull_address ELSE monitored_hosts.pull_address END,
                   revision = monitored_hosts.revision + 1
                 RETURNING (xmax = 0) AS inserted",
                &[&site, &host, &alias, &mode, &status, &parent_host, &agent_type, &norm_pull],
            )
            .await
            .map_err(db_err)?;
        let inserted: bool = row.get(0);
        if inserted {
            imported += 1;
        } else {
            updated += 1;
        }
    }
    a.ultimate.invalidate_cache();
    let skipped = errors.len();
    Ok(Json(serde_json::json!({
        "imported": imported,
        "updated": updated,
        "skipped": skipped,
        "errors": errors,
    })))
}

#[derive(Deserialize)]
pub struct CheckmkApiFetchRequest {
    base_url: String,
    site_name: String,
    username: String,
    secret: String,
    #[serde(default)]
    default_site: String,
    #[serde(default = "default_import_agent_type")]
    default_agent_type: String,
}

fn clean_site_from_folder(folder: &str, fallback: &str) -> String {
    let seg = folder
        .trim_matches(|c: char| c == '/' || c == '~' || c.is_whitespace())
        .split(['/', '~'])
        .rfind(|s| !s.is_empty())
        .unwrap_or("");
    let cleaned: String = seg
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .to_string();
    if valid_id(&cleaned) {
        cleaned
    } else if valid_id(fallback) {
        fallback.to_string()
    } else {
        "default".to_string()
    }
}

fn validate_checkmk_base_url(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return None;
    };
    if rest.contains(['/', '?', '#', '@', '\\']) || rest.chars().any(char::is_control) {
        return None;
    }
    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p.parse::<u16>().ok().filter(|&n| n > 0)?)),
        None => (rest, None),
    };
    if scheme == "http" {
        let ip: std::net::Ipv4Addr = host.parse().ok()?;
        if !(ip.is_private() || ip.is_loopback()) {
            return None;
        }
    } else if !valid_id(host) || host == "169.254.169.254" {
        return None;
    }
    Some(match port_opt {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

fn curl_escape_config(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub async fn fetch_checkmk_hosts(
    Extension(user): Extension<User>,
    Json(req): Json<CheckmkApiFetchRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let Some(base_url) = validate_checkmk_base_url(&req.base_url) else {
        return Ok(Json(serde_json::json!({
            "ok": false,
            "error": "URL Checkmk tidak valid (HTTP wajib IP privat LAN seperti http://192.168.55.112:8081, atau gunakan HTTPS)."
        })));
    };
    let site_name = req.site_name.trim();
    if !valid_id(site_name)
        || req.username.trim().is_empty()
        || req.secret.is_empty()
        || req.username.chars().any(|c| c.is_control())
        || req.secret.chars().any(|c| c.is_control())
        || !matches!(
            req.default_agent_type.as_str(),
            "cmk" | "cmk-mtls" | "rustmon" | "snmpv3"
        )
    {
        return Ok(Json(serde_json::json!({
            "ok": false,
            "error": "Parameter site Checkmk, username, secret, atau tipe agent tidak valid."
        })));
    }
    let url =
        format!("{base_url}/{site_name}/check_mk/api/1.0/domain-types/host_config/collections/all");
    let auth_header = format!(
        "Authorization: Bearer {} {}",
        req.username.trim(),
        req.secret
    );
    let curl_cfg = format!(
        "url = \"{}\"\nheader = \"Accept: application/json\"\nheader = \"{}\"\n",
        curl_escape_config(&url),
        curl_escape_config(&auth_header)
    );
    let mut child = tokio::process::Command::new("curl")
        .args([
            "--config",
            "-",
            "--noproxy",
            "*",
            "--max-redirs",
            "0",
            "--max-time",
            "15",
            "--max-filesize",
            "4194304",
            "--silent",
            "--show-error",
            "--write-out",
            "\n%{http_code}",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            rustmon::log_event("ERROR", "import", &format!("spawn curl gagal: {e}"));
            Code::SERVICE_UNAVAILABLE
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(curl_cfg.as_bytes()).await;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|_| Code::BAD_GATEWAY)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Ok(Json(serde_json::json!({
            "ok": false,
            "error": format!("Gagal menghubungi Checkmk API: {}", stderr.trim())
        })));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let (body_text, code_str) = match text.rsplit_once('\n') {
        Some((b, c)) => (b.trim(), c.trim()),
        None => (text.trim(), ""),
    };
    if code_str != "200" {
        return Ok(Json(serde_json::json!({
            "ok": false,
            "error": format!("Checkmk API mengembalikan HTTP {code_str} (cek site, user automation, dan secret)")
        })));
    }
    let parsed: Value = serde_json::from_str(body_text).map_err(|_| Code::BAD_GATEWAY)?;
    let items = parsed
        .get("value")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let fallback_site = if req.default_site.trim().is_empty() {
        "default"
    } else {
        req.default_site.trim()
    };
    let hosts: Vec<Value> = items
        .iter()
        .filter_map(|v| {
            let host = v.get("id").and_then(Value::as_str)?.trim();
            if host.is_empty() {
                return None;
            }
            let ext = v.get("extensions");
            let folder = ext
                .and_then(|e| e.get("folder"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let attrs = ext.and_then(|e| e.get("attributes"));
            let alias = attrs
                .and_then(|a| a.get("alias"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let ip = attrs
                .and_then(|a| a.get("ipaddress"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let parent = attrs
                .and_then(|a| a.get("parents"))
                .and_then(Value::as_array)
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            Some(serde_json::json!({
                "site": clean_site_from_folder(folder, fallback_site),
                "host": host,
                "alias": alias,
                "parent_host": parent,
                "mode": "pull",
                "agent_type": req.default_agent_type,
                "pull_address": ip,
                "status": "enabled",
            }))
        })
        .collect();
    Ok(Json(serde_json::json!({
        "ok": true,
        "total": hosts.len(),
        "hosts": hosts,
    })))
}

#[derive(Deserialize)]
pub struct TestConnRequest {
    site: String,
    host: String,
    #[serde(default = "default_agent_type")]
    agent_type: String,
    pull_address: String,
}

pub async fn test_connection(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<TestConnRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    if !valid_id(&req.site) || !valid_id(&req.host) {
        return Ok(Json(serde_json::json!({
            "ok": false,
            "error": "Site dan Host name wajib diisi dengan karakter ASCII aman (huruf, angka, titik, _, -)."
        })));
    }
    let Some(endpoint) =
        validate_and_normalize_pull(&req.agent_type, &req.pull_address).filter(|s| !s.is_empty())
    else {
        return Ok(Json(serde_json::json!({
            "ok": false,
            "error": "Alamat IP/Port tidak valid (untuk BMS/Checkmk/SNMPv3 gunakan IP privat LAN seperti 192.168.x.x)."
        })));
    };
    let probe = timeout(Duration::from_secs(18), async {
        match req.agent_type.as_str() {
            "cmk" => compat::pull_checkmk_full(&req.site, &req.host, &endpoint).await,
            "cmk-mtls" => {
                crate::cmk_mtls::pull_checkmk_mtls_full(
                    &req.site,
                    &req.host,
                    &endpoint,
                    &a.agent_receiver,
                )
                .await
            }
            "snmpv3" => snmp::snapshot(&req.site, &req.host, &endpoint)
                .await
                .map(|s| (s, None))
                .ok_or_else(|| format!("SNMPv3 poll ke {endpoint} gagal (cek /run/hwmonitoring/snmp/<site>/<host>/snmp.conf)")),
            "rustmon" => {
                if a.pull.token.is_empty() {
                    return Err("PULL_TOKEN belum dikonfigurasi di .env server".to_string());
                }
                fetch(&endpoint, &a.pull.token)
                    .await
                    .map(|s| (s, None))
                    .ok_or_else(|| format!("gagal menarik /v1/report dari {endpoint} (cek agent mode=pull & PULL_TOKEN)"))
            }
            _ => Err("tipe agent tidak dikenal".to_string()),
        }
    })
    .await;
    match probe {
        Ok(Ok((snap, rich_inv))) => {
            let ver = snap
                .inventory
                .as_ref()
                .and_then(|v| {
                    v.pointer("/software/checkmk_version")
                        .or_else(|| v.pointer("/software/agent_version"))
                })
                .and_then(Value::as_str)
                .unwrap_or("");
            let os_name = snap
                .inventory
                .as_ref()
                .and_then(|v| v.pointer("/software/os"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let reported_hostname = snap
                .inventory
                .as_ref()
                .and_then(|v| v.pointer("/software/reported_hostname"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let pkg_count = rich_inv
                .as_ref()
                .and_then(|v| v.pointer("/software/packages"))
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let sample_services: Vec<String> =
                snap.metrics.iter().take(16).map(|m| m.id.clone()).collect();
            Ok(Json(serde_json::json!({
                "ok": true,
                "agent_type": req.agent_type,
                "endpoint": endpoint,
                "agent_version": ver,
                "agent_os": os_name,
                "reported_hostname": reported_hostname,
                "metrics_count": snap.metrics.len(),
                "has_inventory": rich_inv.is_some() || snap.inventory.is_some(),
                "packages_count": pkg_count,
                "sample_services": sample_services,
            })))
        }
        Ok(Err(err)) => Ok(Json(serde_json::json!({
            "ok": false,
            "agent_type": req.agent_type,
            "endpoint": endpoint,
            "error": err,
        }))),
        Err(_) => Ok(Json(serde_json::json!({
            "ok": false,
            "agent_type": req.agent_type,
            "endpoint": endpoint,
            "error": format!("timeout koneksi ke {endpoint}"),
        }))),
    }
}

pub async fn host_history(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Json<Value>> {
    user.require_audit_read()?;
    let host_row = a
        .db()
        .query_opt(
            "SELECT id, site, host, revision, alias, mode, status, parent_host
             FROM monitored_hosts WHERE id = $1::bigint",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let hist_row = a
        .db()
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
                'revision', revision,
                'alias', alias,
                'mode', mode,
                'status', status,
                'parent_host', parent_host,
                'actor', actor,
                'created', to_jsonb(created)
             ) ORDER BY revision DESC), '[]'::jsonb)
             FROM (
                SELECT revision, alias, mode, status, parent_host, actor, created
                FROM host_config_history
                WHERE host_id = $1::bigint
                ORDER BY revision DESC
                LIMIT 20
             ) h",
            &[&id],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(serde_json::json!({
        "host_id": host_row.get::<_, i64>(0),
        "site": host_row.get::<_, String>(1),
        "host": host_row.get::<_, String>(2),
        "current": {
            "revision": host_row.get::<_, i64>(3),
            "alias": host_row.get::<_, String>(4),
            "mode": host_row.get::<_, String>(5),
            "status": host_row.get::<_, String>(6),
            "parent_host": host_row.get::<_, String>(7),
        },
        "revisions": hist_row.get::<_, Value>(0)
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRestoreRequest {
    revision: i64,
    target_revision: i64,
}

pub async fn host_restore(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(req): Json<HostRestoreRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let target = a
        .db()
        .query_opt(
            "SELECT site, host, alias, mode, status, parent_host
             FROM host_config_history
             WHERE host_id = $1::bigint AND revision = $2::bigint",
            &[&id, &req.target_revision],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let site: String = target.get(0);
    let host: String = target.get(1);
    let alias: String = target.get(2);
    let mode: String = target.get(3);
    let status: String = target.get(4);
    let parent_host: String = target.get(5);
    if mode != "push" && status == "enabled" && a.pull.target(&site, &host).is_none() {
        return Err(Code::UNPROCESSABLE_ENTITY);
    }
    let row = a
        .db()
        .query_opt(
            "WITH prev AS (
                SELECT id, site, host, revision, alias, mode, status, parent_host
                FROM monitored_hosts
                WHERE id = $1::bigint AND revision = $2::bigint
                FOR UPDATE
             ),
             hist AS (
                INSERT INTO host_config_history(host_id, site, host, revision, alias, mode, status, parent_host, actor)
                SELECT id, site, host, revision, alias, mode, status, parent_host, $7::text
                FROM prev
                ON CONFLICT (host_id, revision) DO NOTHING
             ),
             pruned AS (
                DELETE FROM host_config_history
                WHERE host_id = $1::bigint
                  AND id NOT IN (
                    SELECT id FROM host_config_history
                    WHERE host_id = $1::bigint
                    ORDER BY revision DESC
                    LIMIT 19
                  )
             ),
             upd AS (
                UPDATE monitored_hosts h
                SET alias = $3, mode = $4, status = $5, parent_host = $6, revision = h.revision + 1
                FROM prev p
                WHERE h.id = p.id
                RETURNING h.*
             )
             SELECT to_jsonb(upd) FROM upd",
            &[&id, &req.revision, &alias, &mode, &status, &parent_host, &user.actor],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::CONFLICT)?;
    a.ultimate.invalidate_cache();
    Ok(Json(row.get(0)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBatchItem {
    id: i64,
    revision: i64,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    parent_host: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBatchRequest {
    items: Vec<HostBatchItem>,
}

pub async fn host_changes(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<HostBatchRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    if req.items.is_empty() || req.items.len() > 50 {
        return Err(Code::BAD_REQUEST);
    }
    let mut items = req.items;
    items.sort_by_key(|x| x.id);
    let mut seen_ids = std::collections::HashSet::with_capacity(items.len());
    for it in &items {
        if !seen_ids.insert(it.id) {
            return Err(Code::BAD_REQUEST);
        }
        if let Some(al) = it.alias.as_deref() {
            if al.len() > 200 {
                return Err(Code::BAD_REQUEST);
            }
        }
        if let Some(m) = it.mode.as_deref() {
            if !matches!(m, "pull" | "push" | "hybrid") {
                return Err(Code::BAD_REQUEST);
            }
        }
        if let Some(st) = it.status.as_deref() {
            if !matches!(st, "enabled" | "paused" | "archived") {
                return Err(Code::BAD_REQUEST);
            }
        }
        if let Some(ph) = it.parent_host.as_deref() {
            if !ph.is_empty() && !valid_id(ph) {
                return Err(Code::BAD_REQUEST);
            }
        }
    }

    let ids: Vec<i64> = items.iter().map(|x| x.id).collect();
    let existing_rows = a
        .db()
        .query(
            "SELECT id, site, host, alias, mode, status, parent_host
             FROM monitored_hosts WHERE id = ANY($1::bigint[])
             ORDER BY id ASC",
            &[&ids],
        )
        .await
        .map_err(db_err)?;
    if existing_rows.len() != items.len() {
        return Err(Code::CONFLICT);
    }
    let mut cur_map = HashMap::new();
    for r in existing_rows {
        let hid: i64 = r.get(0);
        cur_map.insert(
            hid,
            (
                r.get::<_, String>(1),
                r.get::<_, String>(2),
                r.get::<_, String>(3),
                r.get::<_, String>(4),
                r.get::<_, String>(5),
                r.get::<_, String>(6),
            ),
        );
    }

    let mut revs = Vec::with_capacity(items.len());
    let mut aliases = Vec::with_capacity(items.len());
    let mut modes = Vec::with_capacity(items.len());
    let mut statuses = Vec::with_capacity(items.len());
    let mut parents = Vec::with_capacity(items.len());
    for it in &items {
        let Some((site, host, cur_alias, cur_mode, cur_status, cur_parent)) = cur_map.get(&it.id)
        else {
            return Err(Code::CONFLICT);
        };
        let next_alias = it.alias.clone().unwrap_or_else(|| cur_alias.clone());
        let next_mode = it.mode.clone().unwrap_or_else(|| cur_mode.clone());
        let next_status = it.status.clone().unwrap_or_else(|| cur_status.clone());
        let next_parent = it.parent_host.clone().unwrap_or_else(|| cur_parent.clone());
        if next_parent == *host {
            return Err(Code::BAD_REQUEST);
        }
        if next_mode != "push" && next_status == "enabled" && a.pull.target(site, host).is_none() {
            return Err(Code::UNPROCESSABLE_ENTITY);
        }
        revs.push(it.revision);
        aliases.push(next_alias);
        modes.push(next_mode);
        statuses.push(next_status);
        parents.push(next_parent);
    }

    let expected_len = i64::try_from(items.len()).unwrap_or(0);
    let row = a
        .db()
        .query_one(
            "WITH req AS (
                SELECT * FROM unnest($1::bigint[], $2::bigint[], $3::text[], $4::text[], $5::text[], $6::text[])
                  AS t(id, rev, alias, mode, status, parent_host)
             ),
             locked AS MATERIALIZED (
                SELECT h.id, h.site, h.host, h.revision, h.alias, h.mode, h.status, h.parent_host,
                       r.alias AS new_alias, r.mode AS new_mode, r.status AS new_status, r.parent_host AS new_parent,
                       (h.revision = r.rev) AS rev_ok
                FROM req r
                JOIN monitored_hosts h ON h.id = r.id
                ORDER BY h.id ASC
                FOR UPDATE OF h
             ),
             eligible AS MATERIALIZED (
                SELECT * FROM locked
                WHERE (SELECT count(*) FROM locked) = $7::bigint
                  AND NOT EXISTS (SELECT 1 FROM locked WHERE NOT rev_ok)
             ),
             hist AS (
                INSERT INTO host_config_history(host_id, site, host, revision, alias, mode, status, parent_host, actor)
                SELECT id, site, host, revision, alias, mode, status, parent_host, $8::text
                FROM eligible
                ON CONFLICT (host_id, revision) DO NOTHING
             ),
             upd AS (
                UPDATE monitored_hosts h
                SET alias = e.new_alias,
                    mode = e.new_mode,
                    status = e.new_status,
                    parent_host = e.new_parent,
                    revision = h.revision + 1
                FROM eligible e
                WHERE h.id = e.id
                RETURNING h.id, h.site, h.host, h.revision, h.alias, h.mode, h.status, h.parent_host
             )
             SELECT coalesce(jsonb_agg(to_jsonb(upd) ORDER BY upd.id), '[]'::jsonb) FROM upd",
            &[
                &ids,
                &revs,
                &aliases,
                &modes,
                &statuses,
                &parents,
                &expected_len,
                &user.actor,
            ],
        )
        .await
        .map_err(db_err)?;
    let updated: Value = row.get(0);
    let updated_len = updated.as_array().map_or(0, Vec::len);
    if updated_len != items.len() {
        return Err(Code::CONFLICT);
    }
    a.ultimate.invalidate_cache();
    Ok(Json(serde_json::json!({
        "updated": updated_len,
        "hosts": updated
    })))
}
pub async fn list(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(f): Query<Filter>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    Ok(Json(
        a.db()
            .query_one(
                include_str!("hosts.sql"),
                &[&f.site, &f.status, &f.q, &(i64::from(f.page) * 50)],
            )
            .await
            .map_err(db_err)?
            .get(0),
    ))
}
pub async fn inventory(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    Ok(Json(
        a.db()
            .query_opt(include_str!("inventory.sql"), &[&id])
            .await
            .map_err(db_err)?
            .ok_or(Code::NOT_FOUND)?
            .get(0),
    ))
}
pub async fn poll(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Code> {
    user.require(Role::Operator)?;
    let row = a
        .db()
        .query_opt(
            "SELECT site,host,revision,agent_type,pull_address FROM monitored_hosts WHERE id=$1 AND mode IN ('pull','hybrid') AND status='enabled'",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::CONFLICT)?;
    let _slot = a
        .pull
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Code::TOO_MANY_REQUESTS)?;
    let target_override = format_pull_target(row.get::<_, &str>(3), row.get::<_, &str>(4));
    collect(
        a,
        row.get::<_, &str>(0),
        row.get::<_, &str>(1),
        row.get(2),
        target_override,
    )
    .await
}
#[derive(Deserialize)]
pub struct Decision {
    decision: String,
    seen: String,
    misses: i32,
    previous: String,
}
pub async fn decide(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path((id, check)): Path<(i64, i64)>,
    Json(d): Json<Decision>,
) -> Result<Code> {
    user.require(Role::Admin)?;
    if !matches!(d.decision.as_str(), "active" | "ignored") {
        return Err(Code::BAD_REQUEST);
    }
    let n = a
        .db()
        .execute(
            "UPDATE checks c SET decision=$3,ack='' FROM monitored_hosts h
        WHERE h.id=$1 AND c.id=$2 AND h.site=c.site AND h.host=c.host AND h.status='enabled'
        AND c.seen=$4::text::timestamptz AND c.misses=$5 AND c.decision=$6
        AND ($3='ignored' OR c.misses=0)",
            &[&id, &check, &d.decision, &d.seen, &d.misses, &d.previous],
        )
        .await
        .map_err(db_err)?;
    if n == 0 {
        return Err(Code::CONFLICT);
    }
    Ok(Code::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptAllRequest {
    revision: i64,
    #[serde(default)]
    ids: Vec<i64>,
}

pub async fn accept_all(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(req): Json<AcceptAllRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    if req.ids.len() > 512 {
        return Err(Code::BAD_REQUEST);
    }
    let mut uniq = std::collections::HashSet::with_capacity(req.ids.len());
    for &cid in &req.ids {
        if cid <= 0 || !uniq.insert(cid) {
            return Err(Code::BAD_REQUEST);
        }
    }
    let expected_ids = i64::try_from(req.ids.len()).unwrap_or(0);
    let row = a
        .db()
        .query_one(
            "WITH target AS MATERIALIZED (
                SELECT site, host FROM monitored_hosts
                WHERE id = $1::bigint AND revision = $2::bigint AND status = 'enabled'
                FOR UPDATE
             ),
             candidates AS MATERIALIZED (
                SELECT c.id
                FROM target t
                JOIN checks c ON c.site = t.site AND c.host = t.host
                WHERE c.decision = 'new' AND c.misses = 0
                  AND ($4::bigint = 0 OR c.id = ANY($3::bigint[]))
                ORDER BY c.id ASC
                FOR UPDATE OF c
             ),
             eligible AS MATERIALIZED (
                SELECT id FROM candidates
                WHERE $4::bigint = 0 OR (SELECT count(*) FROM candidates) = $4::bigint
             ),
             updated AS (
                UPDATE checks c
                SET decision = 'active', ack = ''
                FROM eligible e
                WHERE c.id = e.id
                RETURNING c.id
             )
             SELECT (SELECT count(*)::bigint FROM target),
                    (SELECT count(*)::bigint FROM candidates),
                    (SELECT count(*)::bigint FROM updated)",
            &[&id, &req.revision, &req.ids, &expected_ids],
        )
        .await
        .map_err(db_err)?;
    let found_host: i64 = row.get(0);
    let found_candidates: i64 = row.get(1);
    let accepted: i64 = row.get(2);
    if found_host == 0 || (expected_ids > 0 && found_candidates != expected_ids) {
        return Err(Code::CONFLICT);
    }
    a.ultimate.invalidate_cache();
    Ok(Json(serde_json::json!({ "accepted": accepted })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordObservationRequest {
    revision: i64,
    state: String,
}

pub async fn record_observation(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(req): Json<RecordObservationRequest>,
) -> Result<Code> {
    user.require(Role::Admin)?;
    if !matches!(
        req.state.as_str(),
        "UP" | "DOWN" | "UNREACHABLE" | "UNKNOWN"
    ) {
        return Err(Code::BAD_REQUEST);
    }
    let n = a
        .db()
        .execute(
            "WITH target AS MATERIALIZED (
                SELECT id, revision FROM monitored_hosts
                WHERE id = $1::bigint AND revision = $2::bigint AND status = 'enabled'
                FOR UPDATE
             )
             INSERT INTO host_observations(host_id, revision, state, actor)
             SELECT id, revision, $3::text, $4::text FROM target",
            &[&id, &req.revision, &req.state, &user.actor],
        )
        .await
        .map_err(db_err)?;
    if n == 0 {
        return Err(Code::CONFLICT);
    }
    Ok(Code::NO_CONTENT)
}

pub async fn get_observations(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_opt(
            "WITH host_info AS (
                SELECT id, site, host, revision, host_state, status
                FROM monitored_hosts WHERE id = $1::bigint
             ),
             spans AS (
                SELECT state,
                       greatest(0.0, extract(epoch FROM
                         least(lead(observed_at, 1, now()) OVER (ORDER BY observed_at, id),
                               observed_at + interval '180 seconds')
                         - greatest(observed_at, now() - interval '24 hours')
                       ))::double precision AS dur
                FROM host_observations
                WHERE host_id = $1::bigint
                  AND observed_at BETWEEN now() - interval '24 hours 180 seconds' AND now()
             ),
             totals AS (
                SELECT coalesce(sum(dur) FILTER (WHERE state = 'UP'), 0.0)::double precision AS up_s,
                       coalesce(sum(dur) FILTER (WHERE state = 'DOWN'), 0.0)::double precision AS down_s,
                       coalesce(sum(dur) FILTER (WHERE state = 'UNREACHABLE'), 0.0)::double precision AS unreach_s,
                       coalesce(sum(dur) FILTER (WHERE state = 'UNKNOWN'), 0.0)::double precision AS unk_s
                FROM spans
             )
             SELECT jsonb_build_object(
                'host_id', h.id,
                'site', h.site,
                'host', h.host,
                'revision', h.revision,
                'status', h.status,
                'sla_24h', jsonb_build_object(
                    'window_seconds', 86400.0,
                    'up_seconds', t.up_s,
                    'down_seconds', t.down_s,
                    'unreachable_seconds', t.unreach_s,
                    'unknown_state_seconds', t.unk_s,
                    'gap_seconds', greatest(0.0, 86400.0 - t.up_s - t.down_s - t.unreach_s - t.unk_s),
                    'coverage_pct', ((t.up_s + t.down_s + t.unreach_s) * 100.0) / 86400.0,
                    'availability_pct', CASE WHEN (t.up_s + t.down_s + t.unreach_s) > 0.0
                                             THEN (t.up_s * 100.0) / (t.up_s + t.down_s + t.unreach_s)
                                             ELSE NULL END
                ),
                'observations', coalesce((
                    SELECT jsonb_agg(jsonb_build_object(
                        'id', o.id,
                        'revision', o.revision,
                        'state', o.state,
                        'actor', o.actor,
                        'observed_at', to_jsonb(o.observed_at)
                    ) ORDER BY o.observed_at DESC, o.id DESC)
                    FROM (
                        SELECT id, revision, state, actor, observed_at
                        FROM host_observations
                        WHERE host_id = h.id
                        ORDER BY observed_at DESC, id DESC
                        LIMIT 30
                    ) o
                ), '[]'::jsonb)
             )
             FROM host_info h CROSS JOIN totals t",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    Ok(Json(row.get(0)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    interval: u64,
    revision: i64,
    plugins: Vec<String>,
}
pub async fn bake(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(recipe): Json<Recipe>,
) -> Result<Json<rustmon::bakery::Profile>> {
    user.require(Role::Admin)?;
    let row=a.db().query_opt("SELECT site,host,mode FROM monitored_hosts WHERE id=$1 AND revision=$2 AND status='enabled'",&[&id,&recipe.revision]).await.map_err(db_err)?.ok_or(Code::CONFLICT)?;
    let profile = rustmon::bakery::Profile {
        version: 1,
        site: row.get(0),
        host: row.get(1),
        mode: row.get(2),
        revision: recipe.revision,
        interval: recipe.interval,
        plugins: recipe.plugins,
    };
    if !profile.valid() {
        return Err(Code::BAD_REQUEST);
    }
    Ok(Json(profile))
}

pub async fn reporting(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(f): Query<Filter>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    if !f.site.is_empty() && !valid_id(&f.site) {
        return Err(Code::BAD_REQUEST);
    }
    let row = a
        .db()
        .query_one(
            include_str!("reporting.sql"),
            &[&f.site, &(100 * i64::from(f.page))],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_and_pull_helpers_validate_boundaries() {
        assert_eq!(
            validate_checkmk_base_url("http://192.168.55.112:8081/"),
            Some("http://192.168.55.112:8081".into())
        );
        assert_eq!(
            validate_checkmk_base_url("https://cmk.example.local"),
            Some("https://cmk.example.local".into())
        );
        assert_eq!(validate_checkmk_base_url("http://169.254.169.254"), None);
        assert_eq!(validate_checkmk_base_url("http://8.8.8.8:8081"), None);
        assert_eq!(
            validate_checkmk_base_url("http://192.168.55.112:8081/cmk"),
            None
        );
        assert_eq!(
            validate_checkmk_base_url("http://192.168.55.112:8081\n"),
            None
        );

        assert_eq!(clean_site_from_folder("/kantor/MADIUN", "cmk"), "MADIUN");
        assert_eq!(clean_site_from_folder("/", "cmk"), "cmk");
        assert_eq!(clean_site_from_folder("~", ""), "default");

        assert_eq!(curl_escape_config("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(
            validate_and_normalize_pull("cmk", "192.168.47.65"),
            Some("192.168.47.65:6556".into())
        );
        assert_eq!(
            validate_and_normalize_pull("cmk-mtls", "192.168.47.65"),
            Some("192.168.47.65:6556".into())
        );
    }
}
