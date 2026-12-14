use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Html,
    routing::{get, post},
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
#[path = "../ingestion.rs"]
mod ingestion;
#[path = "../management.rs"]
mod management;
#[path = "../rules.rs"]
mod rules;
#[path = "../snmp.rs"]
mod snmp;
struct App {
    directory: Option<identity::Directory>,
    pull: management::Pull,
    db: Client,
    writers: ingestion::Writers,
    agent: String,
    admin: String,
    viewer: Option<String>,
    operator: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    Viewer,
    Operator,
    Admin,
}

#[path = "../delivery.rs"]
mod delivery;
#[path = "../identity.rs"]
mod identity;
use axum::Extension;
use identity::User;

type Shared = State<Arc<App>>;
fn authorize(h: &HeaderMap, key: &str) -> Result<()> {
    if h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        == Some(key)
    {
        Ok(())
    } else {
        Err(Code::UNAUTHORIZED)
    }
}
fn db_err(e: tokio_postgres::Error) -> Code {
    eprintln!("postgres: {e:?}");
    Code::SERVICE_UNAVAILABLE
}
async fn ingest(State(a): Shared, h: HeaderMap, Json(r): Json<WireReport>) -> Result<Code> {
    store_push(&a, h, r, false).await
}
async fn replay(State(a): Shared, h: HeaderMap, Json(r): Json<WireReport>) -> Result<Code> {
    store_push(&a, h, r, true).await
}
async fn store_push(a: &App, h: HeaderMap, r: WireReport, replay: bool) -> Result<Code> {
    authorize(&h, &a.agent)?;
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
    management::store(
        a,
        r.normalize().ok_or(Code::BAD_REQUEST)?,
        None,
        stamp,
        replay,
    )
    .await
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
    let mut data: Value =
        a.db.query_one(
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
    let row=a.db.query_opt("SELECT jsonb_build_object('check',c,'history',(SELECT jsonb_agg(x ORDER BY ts) FROM (SELECT ts,value FROM samples WHERE check_id=c.id AND unit=c.unit ORDER BY ts DESC LIMIT 120)x),'events',(SELECT jsonb_agg(y ORDER BY id DESC) FROM (SELECT * FROM events WHERE check_id=c.id ORDER BY id DESC LIMIT 20)y)) FROM checks c WHERE id=$1",&[&id]).await.map_err(db_err)?.ok_or(Code::NOT_FOUND)?;
    Ok(Json(row.get(0)))
}
#[derive(Deserialize)]
struct Ack {
    note: String,
    changed: String,
}
async fn ack(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(v): Json<Ack>,
) -> Result<Code> {
    user.require(Role::Operator)?;
    if v.note.len() > 500 || v.changed.len() > 64 {
        return Err(Code::BAD_REQUEST);
    }
    let count=a.db.execute("UPDATE checks SET ack=$2 WHERE id=$1 AND state<>'OK' AND changed=$3::text::timestamptz",&[&id,&v.note.trim(),&v.changed]).await.map_err(db_err)?;
    if count == 0 {
        return Err(Code::CONFLICT);
    }
    Ok(Code::NO_CONTENT)
}
async fn health(State(a): Shared) -> Result<Code> {
    a.db.simple_query("SELECT 1").await.map_err(db_err)?;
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
        if tx
            .execute(
                "INSERT INTO rustmon_migrations VALUES (13) ON CONFLICT DO NOTHING",
                &[],
            )
            .await
            .expect("migration revision")
            == 1
        {
            tx.batch_execute(include_str!("../schema.sql"))
                .await
                .expect("schema");
        }
        tx.commit().await.expect("commit migration");
    }
    let pull = management::Pull::load();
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
        pull.verify_separation(&agent, &key);
        Some(key)
    };
    let viewer = optional("VIEWER_TOKEN");
    let operator = optional("OPERATOR_TOKEN");
    assert!(viewer.is_none() || viewer != operator, "duplicate role key");
    let a = Arc::new(App {
        directory: identity::Directory::load(),
        viewer,
        operator,
        writers: ingestion::Writers::open().await,
        db,
        agent,
        admin,
        pull,
    });
    if role == "worker" {
        return management::schedule(a, name).await;
    }
    delivery::start(a.clone()).await;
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
        let mut ticks = 0;
        loop {
            if let Err(e)=maintenance.execute("UPDATE checks SET state='UNKNOWN',changed=now(),ack='' WHERE decision='active' AND EXISTS(SELECT 1 FROM monitored_hosts h WHERE h.site=checks.site AND h.host=checks.host AND h.status='enabled') AND seen<now()-interval '180 seconds' AND state<>'UNKNOWN'",&[]).await{db_err(e);}
            if ticks == 0 {
                if let Err(e)=maintenance.batch_execute("DELETE FROM directory_sessions WHERE expires<=now(); DELETE FROM access_audit WHERE ts<now()-interval '90 days'; DELETE FROM samples WHERE ts<now()-interval '24 hours'; DELETE FROM events WHERE ts<now()-interval '30 days'; DELETE FROM notifications WHERE ts<now()-interval '30 days'").await{db_err(e);}
            }
            ticks = (ticks + 1) % 240;
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
    let router = Router::new()
        .route("/api/hosts", get(management::list).post(management::save))
        .route("/api/hosts/{id}", get(management::inventory))
        .route("/api/hosts/{id}/profile", post(management::bake))
        .route("/api/hosts/{id}/poll", post(management::poll))
        .route("/api/hosts/{id}/services/{check}", post(management::decide))
        .route("/api/workers", get(management::workers))
        .route("/api/reports", get(management::reporting))
        .route("/api/dashboard", get(dashboard))
        .route("/api/checks/{id}", get(detail))
        .route("/api/checks/{id}/ack", post(ack))
        .route("/api/checks/{id}/rule", post(rules::save))
        .route("/api/notifications", get(rules::list))
        .route("/api/notifications/{id}/read", post(rules::read))
        .route("/api/delivery", get(delivery::summary))
        .route("/api/audit", get(identity::audit))
        .route("/api/logout", post(identity::logout))
        .route_layer(axum::middleware::from_fn_with_state(
            a.clone(),
            identity::guard,
        ))
        .route("/api/login", post(identity::login))
        .route(
            "/",
            get(|| async { Html(include_str!("../../web/index.html")) }),
        )
        .route("/healthz", get(health))
        .route("/api/ingest", post(ingest))
        .route("/api/replay", post(replay))
        .layer(DefaultBodyLimit::max(16384))
        .with_state(a);
    let addr = std::env::var("BIND_ADDR").unwrap_or("127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    println!("RustMon listening on {addr}");
    axum::serve(listener, router).await.unwrap();
}
