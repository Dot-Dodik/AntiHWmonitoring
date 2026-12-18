//! Separate the frequent write path from report queries and background jobs.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio_postgres::Statement;
pub struct Writer {
    pub db: Client,
    pub report: Statement,
    pub replay: Statement,
}
pub struct Writers {
    connections: Vec<Writer>,
    cursor: AtomicUsize,
}
fn writable_config(url: &str) -> tokio_postgres::Config {
    let mut config = url
        .parse::<tokio_postgres::Config>()
        .unwrap_or_else(|_| panic!("invalid DATABASE_URL"));
    config.target_session_attrs(tokio_postgres::config::TargetSessionAttrs::ReadWrite);
    if config.get_connect_timeout().is_none() {
        config.connect_timeout(std::time::Duration::from_secs(3));
    }
    config
}

#[test]
fn require_writable_endpoint() {
    let cfg = writable_config("postgresql://localhost:5432,localhost:5433/lab?connect_timeout=7");
    assert_eq!(cfg.get_hosts().len(), 2);
    assert_eq!(cfg.get_ports(), &[5432, 5433]);
    assert_eq!(cfg.get_connect_timeout().unwrap().as_secs(), 7);
    assert_eq!(
        cfg.get_target_session_attrs(),
        tokio_postgres::config::TargetSessionAttrs::ReadWrite
    );
}

pub struct Readers {
    connections: Vec<Client>,
    cursor: AtomicUsize,
}
impl Readers {
    pub async fn open(first: Client, worker_only: bool) -> Self {
        let default = if worker_only { "1" } else { "2" };
        let count: usize = std::env::var("DB_READERS")
            .unwrap_or_else(|_| default.into())
            .parse()
            .expect("DB_READERS must be numeric");
        assert!((1..=16).contains(&count), "expected 1 to 16 DB_READERS");
        let mut connections = Vec::with_capacity(count);
        connections.push(first);
        for _ in 1..count {
            connections.push(connect().await);
        }
        Self {
            connections,
            cursor: AtomicUsize::new(0),
        }
    }
    pub fn next(&self) -> &Client {
        &self.connections[self.cursor.fetch_add(1, Ordering::Relaxed) % self.connections.len()]
    }
}
pub async fn connect() -> Client {
    let raw_url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let config = writable_config(&raw_url);
    static TLS_WARN_ONCE: std::sync::Once = std::sync::Once::new();
    TLS_WARN_ONCE.call_once(|| {
        let non_local = config.get_hosts().iter().any(|h| match h {
            tokio_postgres::config::Host::Tcp(s) => {
                !matches!(s.as_str(), "localhost" | "127.0.0.1" | "::1" | "db")
            }
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(_) => false,
        });
        if non_local {
            rustmon::log_event(
                "WARN",
                "postgres",
                "connecting to non-local PostgreSQL host with NoTls; isolate DB traffic on a private network or encrypted tunnel",
            );
        }
    });
    let mut delay = 1;
    let (db, conn) = loop {
        match config.connect(NoTls).await {
            Ok(pair) => break pair,
            Err(_) if delay <= 8 => {
                rustmon::log_event(
                    "WARN",
                    "postgres",
                    "writable database unavailable, retrying",
                );
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                delay *= 2;
            }
            Err(_) => panic!("writable database unavailable"),
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
        rustmon::log_event(
            "ERROR",
            "postgres",
            "database connection lost, restart required",
        );
        std::process::exit(1)
    });
    db
}
impl Writers {
    pub async fn open() -> Self {
        let count: usize = std::env::var("DB_WRITERS")
            .unwrap_or_else(|_| "4".into())
            .parse()
            .expect("DB_WRITERS must be numeric");
        assert!((1..=16).contains(&count), "expected 1 to 16 DB_WRITERS");
        let mut connections = Vec::with_capacity(count);
        for _ in 0..count {
            let db = connect().await;
            let report = db
                .prepare(include_str!("report.sql"))
                .await
                .expect("prepare report");
            let replay = db
                .prepare(include_str!("replay.sql"))
                .await
                .expect("prepare replay");
            connections.push(Writer { db, report, replay });
        }
        Self {
            connections,
            cursor: AtomicUsize::new(0),
        }
    }
    pub fn next(&self) -> &Writer {
        &self.connections[self.cursor.fetch_add(1, Ordering::Relaxed) % self.connections.len()]
    }
}
