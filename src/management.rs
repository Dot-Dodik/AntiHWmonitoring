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
            if let Some(endpoint) = addr
                .strip_prefix("snmpv3:")
                .or_else(|| addr.strip_prefix("cmk:"))
            {
                assert!(
                    valid_id(site)
                        && valid_id(host)
                        && !matches!(site, "." | "..")
                        && !matches!(host, "." | "..")
                        && snmp::allowed(endpoint),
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
        let token = if targets
            .values()
            .all(|v: &String| v.starts_with("snmpv3:") || v.starts_with("cmk:"))
        {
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
    a: &App,
    r: Snapshot,
    rev: Option<i64>,
    stamp: Option<i64>,
    replay: bool,
) -> Result<Code> {
    if !r.valid() {
        return Err(Code::BAD_REQUEST);
    }
    let complete = r.complete;
    let names: Vec<_> = r.metrics.iter().map(|m| m.id.as_str()).collect();
    let vals: Vec<_> = r.metrics.iter().map(|m| m.value).collect();
    let states: Vec<_> = r.metrics.iter().map(|m| m.state()).collect();
    let units: Vec<_> = r.metrics.iter().map(|m| m.unit.symbol()).collect();
    let summaries: Vec<_> = r
        .metrics
        .iter()
        .map(|m| m.summary.as_deref().unwrap_or(""))
        .collect();
    let mode = if rev.is_some() { "pull" } else { "push" };
    let writer = a.writers.next();
    if replay {
        let ok: bool = writer
            .db
            .query_one(
                &writer.replay,
                &[&r.site, &r.host, &names, &vals, &units, &stamp],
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
    let inv_json = r.inventory.as_ref().map(tokio_postgres::types::Json);
    let ok: bool = writer
        .db
        .query_one(
            &writer.report,
            &[
                &r.site, &r.host, &names, &vals, &states, &mode, &rev, &complete, &units, &stamp,
                &inv_json, &summaries,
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
}
struct InFlightGuard<'a>(&'a scheduler::SchedulerStats);
impl<'a> Drop for InFlightGuard<'a> {
    fn drop(&mut self) {
        self.0.dec_in_flight();
    }
}

async fn collect(a: &App, site: &str, host: &str, revision: i64) -> Result<Code> {
    let addr = a
        .pull
        .target(site, host)
        .ok_or(Code::UNPROCESSABLE_ENTITY)?;
    a.scheduler_stats.inc_attempted();
    a.scheduler_stats.inc_in_flight();
    let _guard = InFlightGuard(&a.scheduler_stats);
    let wait = Duration::from_secs(a.scheduler_cfg.timeout_secs);
    let report = match timeout(wait, async {
        if let Some(endpoint) = addr.strip_prefix("snmpv3:") {
            snmp::snapshot(site, host, endpoint).await
        } else if let Some(endpoint) = addr.strip_prefix("cmk:") {
            compat::pull_checkmk(site, host, endpoint).await
        } else {
            fetch(addr, &a.pull.token).await
        }
    })
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            a.scheduler_stats.inc_failed();
            return Err(Code::BAD_GATEWAY);
        }
        Err(_) => {
            a.scheduler_stats.inc_timed_out();
            a.scheduler_stats.inc_failed();
            return Err(Code::GATEWAY_TIMEOUT);
        }
    };
    if report.site != site || report.host != host || !report.valid() {
        a.scheduler_stats.inc_failed();
        return Err(Code::BAD_GATEWAY);
    }
    let res = store(a, report, Some(revision), None, false).await;
    if res.is_ok() {
        a.scheduler_stats.inc_succeeded();
    } else {
        a.scheduler_stats.inc_failed();
    }
    res
}
pub async fn schedule(a: Arc<App>, name: String) {
    let targets: Vec<_> = a.pull.targets.keys().cloned().collect();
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
                &[&targets, &batch_limit, &base_interval],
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
                match collect(&a, &site, &host, revision).await {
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
    {
        return Err(Code::BAD_REQUEST);
    }
    if c.mode != "push" && c.status == "enabled" && a.pull.target(&c.site, &c.host).is_none() {
        return Err(Code::UNPROCESSABLE_ENTITY);
    }
    let row = if let Some(id) = c.id {
        a.db()
            .query_opt(
                "UPDATE monitored_hosts SET alias=$3,mode=$4,status=$5,parent_host=$8,revision=revision+1
          WHERE site=$1 AND host=$2 AND id=$6 AND revision=$7 RETURNING to_jsonb(monitored_hosts)",
                &[
                    &c.site,
                    &c.host,
                    &c.alias,
                    &c.mode,
                    &c.status,
                    &id,
                    &c.revision,
                    &c.parent_host,
                ],
            )
            .await
    } else {
        a.db()
            .query_opt(
                "INSERT INTO monitored_hosts(site,host,alias,mode,status,parent_host) VALUES($1,$2,$3,$4,$5,$6)
          ON CONFLICT DO NOTHING RETURNING to_jsonb(monitored_hosts)",
                &[&c.site, &c.host, &c.alias, &c.mode, &c.status, &c.parent_host],
            )
            .await
    }
    .map_err(db_err)?
    .ok_or(Code::CONFLICT)?;
    a.ultimate.invalidate_cache();
    Ok(Json(row.get(0)))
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
    let row=a.db().query_opt("SELECT site,host,revision FROM monitored_hosts WHERE id=$1 AND mode IN ('pull','hybrid') AND status='enabled'",&[&id]).await.map_err(db_err)?.ok_or(Code::CONFLICT)?;
    let _slot = a
        .pull
        .slots
        .try_acquire()
        .map_err(|_| Code::TOO_MANY_REQUESTS)?;
    collect(&a, row.get::<_, &str>(0), row.get::<_, &str>(1), row.get(2)).await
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
