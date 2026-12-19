use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Html,
    routing::{delete, get, post},
    Json, Router,
};
use rustmon::{
    protocol::{Snapshot, WireReport},
    secret,
};
use serde::Deserialize;
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio_postgres::{Client, NoTls};
type Code = StatusCode;
type Result<T> = std::result::Result<T, Code>;
#[path = "../agent_ca.rs"]
mod agent_ca;
#[path = "../agent_receiver.rs"]
mod agent_receiver;
#[path = "../auth_local.rs"]
mod auth_local;
#[path = "../auth_plugin.rs"]
mod auth_plugin;
#[path = "../capacity.rs"]
mod capacity;
#[path = "../cmk_mtls.rs"]
mod cmk_mtls;
#[path = "../compat.rs"]
mod compat;
#[path = "../cutover.rs"]
mod cutover;
#[path = "../ingestion.rs"]
mod ingestion;
#[path = "../management.rs"]
mod management;
#[path = "../retention.rs"]
mod retention;
#[path = "../rules.rs"]
mod rules;
#[path = "../scheduler.rs"]
mod scheduler;
#[path = "../snmp.rs"]
mod snmp;
struct App {
    directory: Option<identity::Directory>,
    pull: management::Pull,
    agent_receiver: Arc<agent_receiver::ReceiverState>,
    readers: ingestion::Readers,
    writers: ingestion::Writers,
    ultimate: ultimate::EngineState,
    push_slots: Arc<tokio::sync::Semaphore>,
    auth_slots: tokio::sync::Semaphore,
    scheduler_cfg: scheduler::SchedulerConfig,
    scheduler_stats: scheduler::SchedulerStats,
    agent: String,
    admin: String,
    viewer: Option<String>,
    operator: Option<String>,
    host_tokens: std::collections::HashMap<String, String>,
    local_failures: std::sync::Mutex<std::collections::HashMap<String, Vec<std::time::Instant>>>,
    reset_failures: std::sync::Mutex<std::collections::HashMap<String, Vec<std::time::Instant>>>,
}
impl App {
    pub fn db(&self) -> &Client {
        self.readers.next()
    }
}
const MIGRATIONS: &[(i32, &str)] = &[
    (13, include_str!("../schema.sql")),
    (
        14,
        "CREATE INDEX IF NOT EXISTS checks_active_scope ON checks(site, state, host, service) WHERE decision='active';",
    ),
    (
        15,
        "CREATE TABLE IF NOT EXISTS noc_settings (
            singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
            config jsonb NOT NULL DEFAULT '{}'::jsonb,
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        INSERT INTO noc_settings(singleton, config) VALUES (true, '{}'::jsonb) ON CONFLICT DO NOTHING;
        CREATE TABLE IF NOT EXISTS noc_contacts (
            host_name text PRIMARY KEY,
            device_type text NOT NULL DEFAULT '',
            profile jsonb NOT NULL DEFAULT '{}'::jsonb,
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS noc_alert_state (
            incident_key text PRIMARY KEY,
            main_sent_at timestamptz,
            supervisor_sent_at timestamptz
        );
        CREATE TABLE IF NOT EXISTS noc_schedule_fired (
            slot_key text PRIMARY KEY,
            fired_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS noc_logs (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            ts timestamptz NOT NULL DEFAULT now(),
            channel text NOT NULL,
            role text NOT NULL,
            host_name text NOT NULL,
            recipient text NOT NULL,
            status text NOT NULL,
            error text
        );
        CREATE INDEX IF NOT EXISTS noc_logs_recent ON noc_logs(id DESC);",
    ),
    (16, include_str!("../migration_16.sql")),
    (17, include_str!("../migration_17.sql")),
    (18, include_str!("../migration_18.sql")),
    (19, include_str!("../migration_19.sql")),
    (20, include_str!("../migration_20.sql")),
    (21, include_str!("../migration_21.sql")),
    (22, include_str!("../migration_22.sql")),
    (23, include_str!("../migration_23.sql")),
    (24, include_str!("../migration_24.sql")),
    (25, include_str!("../migration_25.sql")),
    (26, include_str!("../migration_26.sql")),
    (27, include_str!("../migration_27.sql")),
];
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    Viewer,
    Auditor,
    Operator,
    Admin,
    Superadmin,
}

#[path = "../delivery.rs"]
mod delivery;
#[path = "../exporter.rs"]
mod exporter;
#[path = "../identity.rs"]
mod identity;
#[path = "../noc.rs"]
mod noc;
#[path = "../parity.rs"]
mod parity;
#[path = "../ultimate.rs"]
mod ultimate;
#[path = "../xlsx.rs"]
mod xlsx;
use axum::Extension;
use identity::User;

type Shared = State<Arc<App>>;
fn load_host_tokens(
    agent: &str,
    admin: &str,
    pull: &management::Pull,
) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for pair in std::env::var("HOST_TOKENS")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.trim().is_empty())
    {
        let (target, token) = pair
            .trim()
            .split_once('=')
            .expect("expected site/host=token");
        let (site, host) = target.split_once('/').expect("expected site/host");
        assert!(
            rustmon::valid_id(site)
                && rustmon::valid_id(host)
                && token.len() >= 24
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
            "invalid HOST_TOKENS entry"
        );
        assert!(token != agent && token != admin, "use separate host token");
        pull.verify_separation(token, admin);
        assert!(
            map.insert(target.to_string(), token.to_string()).is_none(),
            "duplicate HOST_TOKENS target"
        );
    }
    map
}
fn push_token_known(
    token: &str,
    agent: &str,
    host_tokens: &std::collections::HashMap<String, String>,
) -> bool {
    let mut known = rustmon::secret_eq(token, agent);
    for expected in host_tokens.values() {
        known |= rustmon::secret_eq(token, expected);
    }
    known
}
fn push_token_scoped(
    token: &str,
    site: &str,
    host: &str,
    agent: &str,
    host_tokens: &std::collections::HashMap<String, String>,
) -> bool {
    let scope_key = format!("{site}/{host}");
    if let Some(expected) = host_tokens.get(&scope_key) {
        rustmon::secret_eq(token, expected)
    } else {
        rustmon::secret_eq(token, agent)
    }
}
fn db_err(e: tokio_postgres::Error) -> Code {
    rustmon::log_event("ERROR", "postgres", &format!("{e:?}"));
    Code::SERVICE_UNAVAILABLE
}
async fn ingest(State(a): Shared, h: HeaderMap, Json(r): Json<WireReport>) -> Result<Code> {
    store_push(a, h, r, false).await
}
async fn replay(State(a): Shared, h: HeaderMap, Json(r): Json<WireReport>) -> Result<Code> {
    store_push(a, h, r, true).await
}
async fn store_push(a: Arc<App>, h: HeaderMap, r: WireReport, replay: bool) -> Result<Code> {
    let token = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(Code::UNAUTHORIZED)?;
    if !push_token_known(token, &a.agent, &a.host_tokens) {
        return Err(Code::UNAUTHORIZED);
    }
    let stamp = if let Some(v) = h.get("x-hw-sample-ms") {
        let ms = v
            .to_str()
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or(Code::BAD_REQUEST)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Code::SERVICE_UNAVAILABLE)?
            .as_millis() as i64;
        if ms < now - 86_400_000 || ms > now + 60_000 || (!replay && ms < now - 180_000) {
            return Err(Code::BAD_REQUEST);
        }
        Some(ms)
    } else if replay {
        return Err(Code::BAD_REQUEST);
    } else {
        None
    };
    let snapshot = r.normalize().ok_or(Code::BAD_REQUEST)?;
    if !push_token_scoped(
        token,
        &snapshot.site,
        &snapshot.host,
        &a.agent,
        &a.host_tokens,
    ) {
        return Err(Code::UNAUTHORIZED);
    }
    management::store(a, snapshot, None, stamp, replay).await
}
fn extract_push_token<'a>(a: &App, h: &'a HeaderMap) -> Result<&'a str> {
    let token = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(Code::UNAUTHORIZED)?;
    if !push_token_known(token, &a.agent, &a.host_tokens) {
        return Err(Code::UNAUTHORIZED);
    }
    Ok(token)
}
#[derive(Deserialize)]
struct InventoryUpload {
    site: String,
    host: String,
    inventory: Value,
}
async fn upload_inventory(
    State(a): Shared,
    h: HeaderMap,
    Json(req): Json<InventoryUpload>,
) -> Result<Code> {
    let token = extract_push_token(&a, &h)?;
    if !rustmon::valid_id(&req.site) || !rustmon::valid_id(&req.host) || !req.inventory.is_object()
    {
        return Err(Code::BAD_REQUEST);
    }
    if !push_token_scoped(token, &req.site, &req.host, &a.agent, &a.host_tokens) {
        return Err(Code::UNAUTHORIZED);
    }
    let serialized = serde_json::to_string(&req.inventory).map_err(|_| Code::BAD_REQUEST)?;
    if serialized.len() > 250_000 {
        return Err(Code::PAYLOAD_TOO_LARGE);
    }
    let changed = a
        .writers
        .next()
        .db
        .execute(
            "UPDATE monitored_hosts
             SET hw_sw_inventory = $3::jsonb, inventory_updated_at = statement_timestamp()
             WHERE site = $1 AND host = $2 AND status = 'enabled'",
            &[
                &req.site,
                &req.host,
                &tokio_postgres::types::Json(req.inventory),
            ],
        )
        .await
        .map_err(db_err)?;
    if changed == 0 {
        return Err(Code::NOT_FOUND);
    }
    a.ultimate.invalidate_cache();
    Ok(Code::NO_CONTENT)
}
async fn ingest_batch(
    State(a): Shared,
    h: HeaderMap,
    Json(items): Json<Vec<WireReport>>,
) -> Result<Json<Value>> {
    let token = extract_push_token(&a, &h)?;
    if items.is_empty() || items.len() > 100 {
        return Err(Code::BAD_REQUEST);
    }
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for r in items {
        let Some(snapshot) = r.normalize() else {
            rejected += 1;
            continue;
        };
        if !push_token_scoped(
            token,
            &snapshot.site,
            &snapshot.host,
            &a.agent,
            &a.host_tokens,
        ) {
            rejected += 1;
            continue;
        }
        if management::store(a.clone(), snapshot, None, None, false)
            .await
            .is_ok()
        {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    Ok(Json(
        serde_json::json!({"accepted": accepted, "rejected": rejected}),
    ))
}
#[derive(Deserialize)]
struct CompatTarget {
    site: String,
    host: String,
}
async fn ingest_checkmk(
    State(a): Shared,
    h: HeaderMap,
    Query(q): Query<CompatTarget>,
    body: String,
) -> Result<Code> {
    let token = extract_push_token(&a, &h)?;
    if !push_token_scoped(token, &q.site, &q.host, &a.agent, &a.host_tokens) {
        return Err(Code::UNAUTHORIZED);
    }
    let snap = compat::parse_checkmk_agent(&q.site, &q.host, &body).ok_or(Code::BAD_REQUEST)?;
    management::store(a, snap, None, None, false).await
}
async fn ingest_prometheus(
    State(a): Shared,
    h: HeaderMap,
    Query(q): Query<CompatTarget>,
    body: String,
) -> Result<Code> {
    let token = extract_push_token(&a, &h)?;
    if !push_token_scoped(token, &q.site, &q.host, &a.agent, &a.host_tokens) {
        return Err(Code::UNAUTHORIZED);
    }
    let snap = compat::parse_prometheus_text(&q.site, &q.host, &body).ok_or(Code::BAD_REQUEST)?;
    management::store(a, snap, None, None, false).await
}
async fn ingest_otel(
    State(a): Shared,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>> {
    let token = extract_push_token(&a, &h)?;
    let snaps = compat::parse_otlp_json(&body);
    if snaps.is_empty() {
        return Err(Code::BAD_REQUEST);
    }
    let mut accepted = 0usize;
    for snap in snaps {
        if !push_token_scoped(token, &snap.site, &snap.host, &a.agent, &a.host_tokens) {
            return Err(Code::UNAUTHORIZED);
        }
        management::store(a.clone(), snap, None, None, false).await?;
        accepted += 1;
    }
    Ok(Json(serde_json::json!({"accepted": accepted})))
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Filter {
    site: String,
    status: String,
    q: String,
    page: u32,
}
async fn dashboard(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(f): Query<Filter>,
) -> Result<Json<Value>> {
    let role = user.require(Role::Viewer)?;
    let offset = i64::from(f.page) * 50;
    let mut data: Value = a
        .db()
        .query_one(
            include_str!("../dashboard.sql"),
            &[&f.site, &f.status, &f.q, &offset],
        )
        .await
        .map_err(db_err)?
        .get(0);
    data["actor"] = Value::from(user.actor);
    data["role"] = Value::from(role);
    Ok(Json(data))
}
async fn detail(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_opt(include_str!("../detail.sql"), &[&id])
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    Ok(Json(row.get(0)))
}
#[derive(Deserialize)]
struct Ack {
    note: String,
    changed: String,
    #[serde(default)]
    expires_minutes: Option<i64>,
}
async fn ack(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(v): Json<Ack>,
) -> Result<Code> {
    user.require(Role::Operator)?;
    if v.note.len() > 500
        || v.changed.len() > 64
        || v.expires_minutes
            .is_some_and(|m| !(1..=43_200).contains(&m))
    {
        return Err(Code::BAD_REQUEST);
    }
    let trimmed = v.note.trim();
    let actor = if trimmed.is_empty() {
        ""
    } else {
        user.actor.as_str()
    };
    let count = a
        .db()
        .execute(
            "UPDATE checks
             SET ack=$2,
                 ack_actor=$4,
                 ack_expires_at=CASE WHEN $2='' OR $5::bigint IS NULL THEN NULL ELSE now()+make_interval(mins => $5::bigint::int) END
             WHERE id=$1 AND state<>'OK' AND changed=$3::text::timestamptz",
            &[&id, &trimmed, &v.changed, &actor, &v.expires_minutes],
        )
        .await
        .map_err(db_err)?;
    if count == 0 {
        return Err(Code::CONFLICT);
    }
    a.ultimate.invalidate_cache();
    Ok(Code::NO_CONTENT)
}
async fn health(State(a): Shared) -> Result<Code> {
    let writable: bool = a
        .db()
        .query_one(
            "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'",
            &[],
        )
        .await
        .map_err(db_err)?
        .get(0);
    if !writable {
        return Err(Code::SERVICE_UNAVAILABLE);
    }
    Ok(Code::OK)
}
#[tokio::main]
async fn main() {
    let role = std::env::var("POLL_ROLE").unwrap_or("embedded".into());
    assert!(
        matches!(role.as_str(), "embedded" | "central" | "worker"),
        "invalid POLL_ROLE"
    );
    let name = std::env::var("WORKER_ID").unwrap_or_else(|_| {
        assert_ne!(role, "worker", "set WORKER_ID for standalone pollers");
        "embedded".into()
    });
    assert!(rustmon::valid_id(&name), "invalid WORKER_ID");
    let (admin, agent) = if role == "worker" {
        (String::new(), String::new())
    } else {
        let admin = secret("ADMIN_TOKEN");
        let agent = secret("AGENT_TOKEN");
        assert!(admin != agent, "separate keys required");
        (admin, agent)
    };
    let mut db = ingestion::connect().await;
    if role != "worker" {
        // Never repeat DDL while another replica is preparing queries.
        // Increment the revision when changing schema.sql.
        let tx = db.transaction().await.expect("migration transaction");
        tx.batch_execute(
            "SELECT pg_advisory_xact_lock(78462001);
            CREATE TABLE IF NOT EXISTS rustmon_migrations(revision integer PRIMARY KEY)",
        )
        .await
        .expect("migration lock");
        for &(rev, ddl) in MIGRATIONS {
            if tx
                .execute(
                    "INSERT INTO rustmon_migrations VALUES ($1) ON CONFLICT DO NOTHING",
                    &[&rev],
                )
                .await
                .expect("migration revision")
                == 1
            {
                tx.batch_execute(ddl).await.expect("schema");
            }
        }
        tx.commit().await.expect("commit migration");
        let seed_user = std::env::var("ADMIN_USER")
            .ok()
            .filter(|s| auth_local::valid_username(s.trim()))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "cmkadmin".to_string());
        let seed_pass = std::env::var("ADMIN_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| admin.clone());
        let admin_exists: bool = db
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM local_users WHERE username = $1)",
                &[&seed_user],
            )
            .await
            .expect("check admin user")
            .get(0);
        if !admin_exists {
            let uuid_hex: String = db
                .query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])
                .await
                .expect("seed salt")
                .get(0);
            let salt = auth_local::hex_decode(&uuid_hex).expect("salt hex");
            let pass_hash = auth_local::hash_password(&seed_pass, &salt);
            db.execute(
                "INSERT INTO local_users(username, password_hash, role, display_name)
                 VALUES ($1, $2, 'admin', 'Checkmk Administrator')
                 ON CONFLICT (username) DO NOTHING",
                &[&seed_user, &pass_hash],
            )
            .await
            .expect("seed admin user");
        }
    }
    let pull = management::Pull::load();
    let host_tokens = if role == "worker" {
        std::collections::HashMap::new()
    } else {
        load_host_tokens(&agent, &admin, &pull)
    };
    if role != "worker" {
        pull.verify_separation(&agent, &admin);
    } else {
        assert!(
            !std::env::var("PULL_TARGETS")
                .unwrap_or_default()
                .trim()
                .is_empty(),
            "worker requires targets"
        );
    }
    let optional = |name: &str| {
        if role == "worker" || std::env::var_os(name).is_none_or(|v| v.is_empty()) {
            return None;
        }
        let key = secret(name);
        assert!(key != admin && key != agent, "duplicate role key");
        assert!(
            !host_tokens.values().any(|t| t == &key),
            "duplicate host token"
        );
        pull.verify_separation(&agent, &key);
        Some(key)
    };
    let viewer = optional("VIEWER_TOKEN");
    let operator = optional("OPERATOR_TOKEN");
    assert!(viewer.is_none() || viewer != operator, "duplicate role key");
    let max_pending_push: usize = std::env::var("MAX_PENDING_PUSH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            s.trim()
                .parse::<usize>()
                .expect("MAX_PENDING_PUSH must be numeric")
        })
        .unwrap_or(64);
    assert!(
        (1..=1024).contains(&max_pending_push),
        "expected 1 to 1024 MAX_PENDING_PUSH"
    );
    let auth_hash_concurrency: usize = std::env::var("AUTH_HASH_CONCURRENCY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            s.trim()
                .parse::<usize>()
                .expect("AUTH_HASH_CONCURRENCY must be numeric")
        })
        .unwrap_or(2);
    assert!(
        (1..=8).contains(&auth_hash_concurrency),
        "expected 1 to 8 AUTH_HASH_CONCURRENCY"
    );
    let receiver_port = std::env::var("AGENT_RECEIVER_BIND")
        .ok()
        .and_then(|s| s.trim().parse::<std::net::SocketAddr>().ok())
        .map(|a| a.port())
        .unwrap_or(agent_receiver::DEFAULT_RECEIVER_PORT);
    let receiver_admin_user = std::env::var("ADMIN_USER")
        .ok()
        .filter(|s| auth_local::valid_username(s.trim()))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "cmkadmin".to_string());
    let receiver_admin_secret = std::env::var("ADMIN_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| admin.clone());
    let needs_receiver_db = role != "worker" || pull.has_mtls_targets();
    let receiver_db = if needs_receiver_db {
        Some(Arc::new(ingestion::connect().await))
    } else {
        None
    };
    let agent_receiver = agent_receiver::ReceiverState::init_persistent(
        receiver_db,
        receiver_admin_user,
        receiver_admin_secret,
        receiver_port,
        role != "worker",
    )
    .await;
    let a = Arc::new(App {
        directory: identity::Directory::load(),
        viewer,
        operator,
        host_tokens,
        local_failures: std::sync::Mutex::new(std::collections::HashMap::new()),
        reset_failures: std::sync::Mutex::new(std::collections::HashMap::new()),
        writers: ingestion::Writers::open().await,
        readers: ingestion::Readers::open(db, role == "worker").await,
        ultimate: ultimate::EngineState::new(),
        push_slots: Arc::new(tokio::sync::Semaphore::new(max_pending_push)),
        auth_slots: tokio::sync::Semaphore::new(auth_hash_concurrency),
        scheduler_cfg: scheduler::SchedulerConfig::from_env(),
        scheduler_stats: scheduler::SchedulerStats::new(),
        agent_receiver,
        agent,
        admin,
        pull,
    });
    if role == "worker" {
        return management::schedule(a, name).await;
    }
    agent_receiver::maybe_spawn_receiver(a.agent_receiver.clone()).await;
    let retention_days: u32 = std::env::var("SAMPLES_RETENTION_DAYS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            s.trim()
                .parse::<u32>()
                .expect("SAMPLES_RETENTION_DAYS must be numeric")
        })
        .unwrap_or(30);
    assert!(
        (1..=1465).contains(&retention_days),
        "expected 1 to 1465 SAMPLES_RETENTION_DAYS"
    );
    delivery::start(a.clone()).await;
    exporter::start_scheduler(a.clone());
    if std::env::var("ENABLE_NOC_WORKER").as_deref() != Ok("0") {
        noc::start(a.clone());
    }
    let enable_rollups = std::env::var("ENABLE_ROLLUPS").as_deref() != Ok("0");
    if role == "embedded" {
        tokio::spawn(management::schedule(a.clone(), name));
    }
    tokio::spawn(async move {
        // This session owns the lock until disconnect. Other replicas retry.
        let maintenance = ingestion::connect().await;
        loop {
            match maintenance
                .query_one("SELECT pg_try_advisory_lock(78462002)", &[])
                .await
            {
                Ok(row) if row.get::<_, bool>(0) => break,
                Ok(_) => {}
                Err(e) => {
                    db_err(e);
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let daily_keep_def = retention_days.clamp(365, 1465) as i32;
        let m5_keep_def = retention_days.min(14) as i32;
        let raw_keep_def = retention_days.min(90) as i32;
        let hourly_keep_def = retention_days.min(1465) as i32;
        let rollup_sql = "
            INSERT INTO samples_5m(check_id,bucket,min_val,avg_val,max_val,count_n,ok_n,warn_n,crit_n)
            SELECT check_id,
                   to_timestamp(floor(extract(epoch from ts)/300.0)*300.0) AS b,
                   min(value),avg(value),max(value),count(*)::int,
                   count(*) FILTER(WHERE state='OK')::int,
                   count(*) FILTER(WHERE state='WARN')::int,
                   count(*) FILTER(WHERE state='CRIT')::int
            FROM samples
            WHERE ts>=now()-interval '15 minutes'
            GROUP BY check_id,b
            ON CONFLICT(check_id,bucket) DO UPDATE SET
              min_val=excluded.min_val,avg_val=excluded.avg_val,max_val=excluded.max_val,
              count_n=excluded.count_n,ok_n=excluded.ok_n,warn_n=excluded.warn_n,crit_n=excluded.crit_n;
            INSERT INTO samples_hourly(check_id,bucket,min_val,avg_val,max_val,count_n,ok_n,warn_n,crit_n)
            SELECT check_id,date_trunc('hour',ts) AS b,min(value),avg(value),max(value),count(*)::int,
                   count(*) FILTER(WHERE state='OK')::int,
                   count(*) FILTER(WHERE state='WARN')::int,
                   count(*) FILTER(WHERE state='CRIT')::int
            FROM samples
            WHERE ts>=date_trunc('hour',now()-interval '2 hours')
            GROUP BY check_id,b
            ON CONFLICT(check_id,bucket) DO UPDATE SET
              min_val=excluded.min_val,avg_val=excluded.avg_val,max_val=excluded.max_val,
              count_n=excluded.count_n,ok_n=excluded.ok_n,warn_n=excluded.warn_n,crit_n=excluded.crit_n;
            INSERT INTO samples_daily(check_id,bucket,min_val,avg_val,max_val,count_n,ok_n,warn_n,crit_n)
            SELECT check_id,date_trunc('day',ts) AS b,min(value),avg(value),max(value),count(*)::int,
                   count(*) FILTER(WHERE state='OK')::int,
                   count(*) FILTER(WHERE state='WARN')::int,
                   count(*) FILTER(WHERE state='CRIT')::int
            FROM samples
            WHERE ts>=date_trunc('day',now()-interval '1 day')
            GROUP BY check_id,b
            ON CONFLICT(check_id,bucket) DO UPDATE SET
              min_val=excluded.min_val,avg_val=excluded.avg_val,max_val=excluded.max_val,
              count_n=excluded.count_n,ok_n=excluded.ok_n,warn_n=excluded.warn_n,crit_n=excluded.crit_n;
        ";
        let tick_sql = "
            UPDATE checks SET state='UNKNOWN',state_code=3,state_type='HARD',attempt=max_attempts,changed=now(),ack='',ack_expires_at=NULL,ack_actor=''
            WHERE decision='active' AND EXISTS(SELECT 1 FROM monitored_hosts h WHERE h.site=checks.site AND h.host=checks.host AND h.status='enabled')
              AND seen<now()-interval '180 seconds' AND state<>'UNKNOWN';
            UPDATE monitored_hosts h
            SET host_state = CASE
              WHEN h.last_seen IS NOT NULL AND h.last_seen >= now()-interval '180 seconds' THEN 0
              WHEN h.parent_host <> '' AND EXISTS (
                SELECT 1 FROM monitored_hosts p
                WHERE p.site = h.site AND p.host = h.parent_host
                  AND (p.last_seen IS NULL OR p.last_seen < now()-interval '180 seconds' OR p.host_state IN (1, 2))
              ) THEN 2
              ELSE 1
            END
            WHERE h.status='enabled' AND h.host_state IS DISTINCT FROM CASE
              WHEN h.last_seen IS NOT NULL AND h.last_seen >= now()-interval '180 seconds' THEN 0
              WHEN h.parent_host <> '' AND EXISTS (
                SELECT 1 FROM monitored_hosts p
                WHERE p.site = h.site AND p.host = h.parent_host
                  AND (p.last_seen IS NULL OR p.last_seen < now()-interval '180 seconds' OR p.host_state IN (1, 2))
              ) THEN 2
              ELSE 1
            END;
            UPDATE checks SET ack='',ack_expires_at=NULL,ack_actor=''
            WHERE ack<>'' AND ack_expires_at IS NOT NULL AND ack_expires_at<=now();
        ";
        let mut ticks = 0;
        loop {
            if let Err(e) = maintenance.batch_execute(tick_sql).await {
                db_err(e);
            }
            if enable_rollups {
                if let Err(e) = maintenance.batch_execute(rollup_sql).await {
                    db_err(e);
                }
            }
            if ticks == 0 {
                let (raw_d, m5_d, hr_d, dy_d, aud_d) = match maintenance
                    .query_opt(
                        "SELECT raw_days, m5_days, hourly_days, daily_days, audit_days FROM retention_policies WHERE singleton = true",
                        &[],
                    )
                    .await
                {
                    Ok(Some(r)) => (
                        r.get::<_, i32>(0).clamp(1, 90),
                        r.get::<_, i32>(1).clamp(7, 180),
                        r.get::<_, i32>(2).clamp(30, 1465),
                        r.get::<_, i32>(3).clamp(90, 3650),
                        r.get::<_, i32>(4).clamp(30, 1465),
                    ),
                    _ => (raw_keep_def, m5_keep_def, hourly_keep_def, daily_keep_def, 90),
                };
                let purge_sql = format!(
                    "DELETE FROM directory_sessions WHERE expires<=now();
                     DELETE FROM user_sessions WHERE expires<=now();
                     DELETE FROM access_audit WHERE ts<now()-interval '{aud_d} days';
                     DELETE FROM samples WHERE ts<now()-interval '{raw_d} days';
                     DELETE FROM samples_5m WHERE bucket<now()-interval '{m5_d} days';
                     DELETE FROM samples_hourly WHERE bucket<now()-interval '{hr_d} days';
                     DELETE FROM samples_daily WHERE bucket<now()-interval '{dy_d} days';
                     DELETE FROM downtimes WHERE ends_at<now()-interval '30 days';
                     DELETE FROM bulk_operations WHERE created_at<now()-interval '7 days';
                     DELETE FROM events WHERE ts<now()-interval '{raw_d} days';
                     DELETE FROM host_observations WHERE observed_at<now()-greatest(interval '25 hours', interval '{raw_d} days');
                     DELETE FROM host_config_history h
                      WHERE h.id NOT IN (
                        SELECT id FROM host_config_history x
                        WHERE x.host_id = h.host_id
                        ORDER BY x.revision DESC LIMIT 20
                      );
                     DELETE FROM rule_history WHERE created<now()-interval '{aud_d} days';
                     DELETE FROM notifications WHERE ts<now()-interval '30 days';
                     DELETE FROM noc_schedule_fired WHERE fired_at<now()-interval '3 days';
                     DELETE FROM noc_logs WHERE id NOT IN (SELECT id FROM noc_logs ORDER BY id DESC LIMIT 200)"
                );
                if let Err(e) = maintenance.batch_execute(&purge_sql).await {
                    db_err(e);
                }
            }
            ticks = (ticks + 1) % 240;
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
    let router = Router::new()
        .route("/api/hosts", get(management::list).post(management::save))
        .route(
            "/api/hosts/test-connection",
            post(management::test_connection),
        )
        .route(
            "/api/hosts/import/checkmk-api",
            post(management::fetch_checkmk_hosts),
        )
        .route("/api/host-changes", post(management::host_changes))
        .route(
            "/api/hosts/{id}",
            get(management::inventory).delete(management::delete_host),
        )
        .route("/api/hosts/{id}/history", get(management::host_history))
        .route("/api/hosts/{id}/restore", post(management::host_restore))
        .route("/api/hosts/{id}/profile", post(management::bake))
        .route("/api/hosts/{id}/poll", post(management::poll))
        .route("/api/hosts/{id}/accept-all", post(management::accept_all))
        .route(
            "/api/hosts/{id}/services/accept-all",
            post(management::accept_all),
        )
        .route("/api/hosts/{id}/services/{check}", post(management::decide))
        .route(
            "/api/hosts/{id}/observations",
            get(management::get_observations).post(management::record_observation),
        )
        .route("/api/workers", get(management::workers))
        .route("/api/reports", get(management::reporting))
        .route("/api/dashboard", get(dashboard))
        .route("/api/metrics", get(ultimate::prometheus_metrics))
        .route("/api/checks/{id}", get(detail))
        .route("/api/checks/{id}/series", get(ultimate::check_series))
        .route("/api/checks/{id}/xlsx", get(exporter::check_xlsx))
        .route("/api/checks/{id}/ack", post(ack))
        .route("/api/checks/{id}/rule", post(rules::save))
        .route("/api/checks/{id}/rule/simulate", post(rules::simulate))
        .route("/api/checks/{id}/rule/history", get(rules::history))
        .route("/api/checks/{id}/rule/restore", post(rules::restore))
        .route("/api/notifications", get(rules::list))
        .route("/api/notifications/{id}/read", post(rules::read))
        .route("/api/delivery", get(delivery::summary))
        .route("/api/audit", get(identity::audit))
        .route("/api/logout", post(identity::logout))
        .route("/api/noc/overview", get(noc::overview))
        .route("/api/noc/acknowledge", post(noc::acknowledge))
        .route("/api/noc/export", get(noc::export))
        .route(
            "/api/noc/settings",
            get(noc::get_settings).post(noc::save_settings),
        )
        .route(
            "/api/noc/contacts",
            post(noc::upsert_contact).delete(noc::delete_contact),
        )
        .route("/api/noc/test", post(noc::test_channel))
        .route("/api/noc/send-host", post(noc::send_host))
        .route("/api/export/catalog", get(exporter::catalog))
        .route("/api/export/compare", get(exporter::compare))
        .route("/api/export/download", get(exporter::download))
        .route(
            "/api/export/schedules",
            get(exporter::list_schedules).post(exporter::save_schedule),
        )
        .route(
            "/api/export/schedules/{id}",
            delete(exporter::delete_schedule),
        )
        .route(
            "/api/export/schedules/{id}/run",
            post(exporter::run_schedule_now),
        )
        .route(
            "/api/export/schedules/{id}/download",
            get(exporter::download_scheduled),
        )
        .route("/api/ultimate/hosts", get(ultimate::hosts))
        .route(
            "/api/ultimate/hosts/{id}/services",
            get(ultimate::host_services),
        )
        .route(
            "/api/ultimate/checks/{id}/series",
            get(ultimate::check_series),
        )
        .route("/api/ultimate/search", get(ultimate::search))
        .route("/api/ultimate/bulk/preview", post(ultimate::bulk_preview))
        .route("/api/ultimate/bulk/apply", post(ultimate::bulk_apply))
        .route("/api/ultimate/downtimes", get(ultimate::downtimes))
        .route(
            "/api/ultimate/downtimes/{id}",
            delete(ultimate::delete_downtime),
        )
        .route(
            "/api/ultimate/views",
            get(ultimate::list_views).post(ultimate::save_view),
        )
        .route("/api/ultimate/views/{id}", delete(ultimate::delete_view))
        .route("/api/ultimate/engine", get(ultimate::engine))
        .route(
            "/api/ultimate/rollouts",
            get(ultimate::list_rollouts).post(ultimate::create_rollout),
        )
        .route(
            "/api/ultimate/rollouts/{id}/report",
            post(ultimate::report_rollout),
        )
        .route("/api/ultimate/storage", get(ultimate::storage))
        .route("/api/ultimate/compliance", get(ultimate::compliance))
        .route("/api/ultimate/changes", get(ultimate::list_changes))
        .route(
            "/api/ultimate/changes/activate",
            post(ultimate::activate_changes),
        )
        .route(
            "/api/ultimate/changes/discard",
            post(ultimate::discard_changes),
        )
        .route(
            "/api/ultimate/snmp-rules",
            get(ultimate::list_snmp_rules).post(ultimate::save_snmp_rule),
        )
        .route(
            "/api/ultimate/snmp-rules/{id}",
            delete(ultimate::delete_snmp_rule),
        )
        .route(
            "/api/ultimate/hosts/{id}/discover",
            post(ultimate::discover_host_services),
        )
        .route(
            "/api/ultimate/checkmk/test",
            post(ultimate::test_checkmk_compat),
        )
        .route("/api/ultimate/scheduler", get(ultimate::scheduler_status))
        .route("/api/ultimate/sla", get(ultimate::sla_report))
        .route(
            "/api/ultimate/retention",
            get(ultimate::get_retention).post(ultimate::save_retention),
        )
        .route("/api/ultimate/addon-parity", get(ultimate::addon_parity))
        .route("/api/ultimate/capacity", get(ultimate::capacity_report))
        .route(
            "/api/ultimate/cutover",
            get(ultimate::list_cutover).post(ultimate::save_cutover),
        )
        .route(
            "/api/ultimate/cutover/{id}/evaluate",
            post(ultimate::evaluate_cutover),
        )
        .route(
            "/api/ultimate/users",
            get(ultimate::list_users).post(ultimate::save_user),
        )
        .route("/api/ultimate/users/{id}", delete(ultimate::delete_user))
        .route(
            "/api/ultimate/users/password",
            post(ultimate::change_password),
        )
        .route(
            "/api/ultimate/users/{id}/reset-2fa",
            post(auth_plugin::admin_reset_user_2fa),
        )
        .route(
            "/api/auth/settings",
            get(auth_plugin::get_settings).post(auth_plugin::save_settings),
        )
        .route("/api/auth/profile", get(auth_plugin::get_profile))
        .route(
            "/api/auth/profile/contact",
            post(auth_plugin::update_profile_contact),
        )
        .route("/api/auth/2fa/enroll", post(auth_plugin::enroll_totp))
        .route("/api/auth/2fa/confirm", post(auth_plugin::confirm_totp))
        .route("/api/auth/2fa/disable", post(auth_plugin::disable_totp))
        .route("/api/agent/ca", get(agent_receiver::api_ca_status))
        .route("/api/agent/ca/rotate", post(agent_receiver::api_ca_rotate))
        .route("/api/agent/ca/backup", post(agent_receiver::api_ca_backup))
        .route(
            "/api/agent/ca/restore",
            post(agent_receiver::api_ca_restore),
        )
        .route("/api/agent/tokens", post(agent_receiver::api_mint_token))
        .route(
            "/api/agent/registrations",
            get(agent_receiver::api_list_registrations),
        )
        .route(
            "/api/agent/registrations/{uuid}/revoke",
            post(agent_receiver::api_revoke_registration),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            a.clone(),
            identity::guard,
        ))
        .route(
            "/{site}/check_mk/api/1.0/domain-types/internal/actions/discover-receiver/invoke",
            get(agent_receiver::api_discover_receiver),
        )
        .route("/api/login", post(identity::login))
        .route("/api/auth/providers", get(auth_plugin::providers))
        .route(
            "/api/auth/2fa/verify-login",
            post(auth_plugin::verify_two_factor_login),
        )
        .route(
            "/api/auth/forgot-password",
            post(auth_plugin::forgot_password),
        )
        .route(
            "/api/auth/reset-password",
            post(auth_plugin::reset_password),
        )
        .route("/api/auth/google/start", get(auth_plugin::google_start))
        .route(
            "/api/auth/google/callback",
            get(auth_plugin::google_callback),
        )
        .route("/noc", get(noc::page))
        .route("/export", get(exporter::page))
        .route(
            "/",
            get(|| async {
                (
                    [
                        ("x-content-type-options", "nosniff"),
                        ("x-frame-options", "DENY"),
                        ("referrer-policy", "no-referrer"),
                        ("cache-control", "no-store"),
                    ],
                    Html(include_str!("../../web/index.html")),
                )
            }),
        )
        .route("/healthz", get(health))
        .route("/api/ingest", post(ingest))
        .route("/api/replay", post(replay))
        .layer(DefaultBodyLimit::max(16384))
        .merge(
            Router::new()
                .route("/api/hosts/import", post(management::import_hosts))
                .route_layer(axum::middleware::from_fn_with_state(
                    a.clone(),
                    identity::guard,
                ))
                .layer(DefaultBodyLimit::max(262_144)),
        )
        .merge(
            Router::new()
                .route("/api/ingest/batch", post(ingest_batch))
                .route("/api/ingest/checkmk", post(ingest_checkmk))
                .route("/api/ingest/prometheus", post(ingest_prometheus))
                .route("/api/ingest/otel", post(ingest_otel))
                .route("/api/inventory", post(upload_inventory))
                .layer(DefaultBodyLimit::max(262_144)),
        )
        .with_state(a);
    let addr = std::env::var("BIND_ADDR").unwrap_or("127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    rustmon::log_event("INFO", "server", &format!("listening on {addr}"));
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
}
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    rustmon::log_event("INFO", "server", "shutdown signal received");
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_token_scope_isolation() {
        let mut pinned = std::collections::HashMap::new();
        pinned.insert(
            "lab/pinned".to_string(),
            "host_token_1234567890123456".to_string(),
        );
        let global = "global_agent_12345678901234";
        assert!(push_token_known(global, global, &pinned));
        assert!(push_token_known(
            "host_token_1234567890123456",
            global,
            &pinned
        ));
        assert!(!push_token_known(
            "wrong_token_12345678901234",
            global,
            &pinned
        ));
        assert!(push_token_scoped(
            "host_token_1234567890123456",
            "lab",
            "pinned",
            global,
            &pinned
        ));
        assert!(!push_token_scoped(global, "lab", "pinned", global, &pinned));
        assert!(push_token_scoped(global, "lab", "other", global, &pinned));
        assert!(!push_token_scoped(
            "host_token_1234567890123456",
            "lab",
            "other",
            global,
            &pinned
        ));
    }
}
