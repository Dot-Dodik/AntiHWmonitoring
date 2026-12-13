// Shared agent transport. No shell expansion or remote commands.
use rustmon::{
    protocol::{Metric, Snapshot, Unit},
    secret, Report,
};
use std::{
    env,
    io::{Read, Write},
    net::TcpStream,
    thread,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[cfg(target_os = "linux")]
#[path = "agent_linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "agent_windows.rs"]
mod platform;
use platform::collect;

fn encode(r: Report) -> Result<serde_json::Value> {
    if !r.valid() {
        return Err("invalid report".into());
    }
    match env::var("AGENT_PROTOCOL").as_deref().unwrap_or("2") {
        "1" => Ok(serde_json::to_value(r)?),
        "2" => {
            let mut s = Snapshot::from(r);
            platform::enrich(&mut s)?;
            if !s.valid() {
                return Err("invalid snapshot".into());
            }
            Ok(serde_json::to_value(s)?)
        }
        _ => Err("expected AGENT_PROTOCOL 1 or 2".into()),
    }
}
fn send(addr: &str, key: &str, r: Report) -> Result<()> {
    let body = serde_json::to_string(&encode(r)?)?;
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    s.set_write_timeout(Some(Duration::from_secs(8)))?;
    write!(s,"POST /api/ingest HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len())?;
    let mut response = String::new();
    s.take(4096).read_to_string(&mut response)?;
    if !response.starts_with("HTTP/1.1 204") {
        return Err("ingest failed".into());
    }
    Ok(())
}
async fn serve_pull() -> Result<()> {
    use axum::{
        http::{HeaderMap, StatusCode},
        routing::get,
        Json, Router,
    };
    use std::sync::Arc;
    let key = Arc::new(format!("Bearer {}", secret("PULL_TOKEN")));
    let busy = Arc::new(tokio::sync::Semaphore::new(1));
    let router = Router::new().route(
        "/v1/report",
        get(move |h: HeaderMap| {
            let key = key.clone();
            let busy = busy.clone();
            async move {
                if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(key.as_str()) {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                let permit = busy
                    .try_acquire_owned()
                    .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
                let r = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    collect().and_then(encode).ok()
                })
                .await
                .ok()
                .flatten();
                r.map(Json).ok_or(StatusCode::SERVICE_UNAVAILABLE)
            }
        }),
    );
    let addr = env::var("PULL_BIND").unwrap_or("127.0.0.1:9876".into());
    axum::serve(tokio::net::TcpListener::bind(addr).await?, router).await?;
    Ok(())
}
fn main() -> Result<()> {
    platform::validate()?;
    if env::args().any(|arg| arg == "--print-report") {
        println!("{}", serde_json::to_string_pretty(&encode(collect()?)?)?);
        return Ok(());
    }
    match env::var("AGENT_MODE").as_deref().unwrap_or("push") {
        "pull" => return tokio::runtime::Runtime::new()?.block_on(serve_pull()),
        "push" => {}
        _ => return Err("expected AGENT_MODE push or pull".into()),
    }
    let addr = env::var("SERVER_ADDR")?;
    if addr.contains(char::is_whitespace) {
        return Err("invalid server".into());
    }
    let key = secret("AGENT_TOKEN");
    let interval = env::var("INTERVAL")
        .unwrap_or("60".into())
        .parse::<u64>()?
        .clamp(5, 120);
    loop {
        let res = collect().and_then(|r| send(&addr, &key, r));
        if env::args().any(|v| v == "--once") {
            return res;
        }
        if let Err(e) = res {
            eprintln!("collector: {e}")
        }
        thread::sleep(Duration::from_secs(interval - 1))
    }
}
