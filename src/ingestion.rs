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
pub async fn connect() -> Client {
    let (db, conn) =
        tokio_postgres::connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL"), NoTls)
            .await
            .expect("database connection");
    tokio::spawn(async move {
        let _ = conn.await;
        eprintln!("database connection lost, restart required");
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
