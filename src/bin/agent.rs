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
mod buffer;
mod plugins;

fn encode(r: Report) -> Result<serde_json::Value> {
    if !r.valid() {
        return Err("invalid report".into());
    }
    match env::var("AGENT_PROTOCOL").as_deref().unwrap_or("2") {
        "1" => Ok(serde_json::to_value(r)?),
        "2" => {
            let mut s = Snapshot::from(r);
            platform::enrich(&mut s)?;
            plugins::enrich(&mut s);
            if !s.valid() {
                return Err("invalid snapshot".into());
            }
            Ok(serde_json::to_value(s)?)
        }
        _ => Err("expected AGENT_PROTOCOL 1 or 2".into()),
    }
}
fn send(addr: &str, key: &str, body: &str, stamp: Option<i64>, replay: bool) -> Result<()> {
    let mut extra = String::new();
    if let Some(ms) = stamp {
        extra = format!("X-HW-Sample-Ms: {ms}\r\n");
    }
    let route = if replay { "replay" } else { "ingest" };
    use std::net::ToSocketAddrs;
    let mut stream = None;
    for dest in addr.to_socket_addrs()?.take(2) {
        if let Ok(s) = TcpStream::connect_timeout(&dest, Duration::from_secs(4)) {
            stream = Some(s);
            break;
        }
    }
    let mut s = stream.ok_or("server unreachable")?;
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    s.set_write_timeout(Some(Duration::from_secs(8)))?;
    write!(s,"POST /api/{route} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len())?;
    let mut response = String::new();
    s.take(4096).read_to_string(&mut response)?;
    if !matches!(
        response
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1)),
        Some("204")
    ) {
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
    let key = Arc::new(secret("PULL_TOKEN"));
    let busy = Arc::new(tokio::sync::Semaphore::new(1));
    let router = Router::new().route(
        "/v1/report",
        get(move |h: HeaderMap| {
            let key = key.clone();
            let busy = busy.clone();
            async move {
                let authorized = h
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .is_some_and(|token| rustmon::secret_eq(token, &key));
                if !authorized {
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
    plugins::init()?;
    platform::validate()?;
    if env::args().any(|arg| arg == "--print-report") {
        println!("{}", serde_json::to_string_pretty(&encode(collect()?)?)?);
        return Ok(());
    }
    let mode = env::var("AGENT_MODE").unwrap_or("push".into());
    match mode.as_str() {
        "pull" => return tokio::runtime::Runtime::new()?.block_on(serve_pull()),
        "push" => {}
        "hybrid" => {
            if env::args().any(|arg| arg == "--once") {
                return Err("hybrid requires continuous operation".into());
            }
            if secret("PULL_TOKEN") == secret("AGENT_TOKEN") {
                return Err("use separate tokens".into());
            }
        }
        _ => return Err("expected AGENT_MODE push, pull or hybrid".into()),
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
    let buffer = buffer::Buffer::load()?;
    if mode == "hybrid" {
        thread::spawn(move || loop {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                push_loop(addr.clone(), key.clone(), interval, buffer.clone())
            }));
            match res {
                Ok(Ok(())) => break,
                Ok(Err(e)) => rustmon::log_event("WARN", "agent", &format!("push: {e}")),
                Err(_) => rustmon::log_event("ERROR", "agent", "push loop panicked"),
            }
            thread::sleep(Duration::from_secs(5));
        });
        return tokio::runtime::Runtime::new()?.block_on(serve_pull());
    }
    push_loop(addr, key, interval, buffer)
}
fn push_loop(
    addr: String,
    key: String,
    interval: u64,
    buffer: Option<buffer::Buffer>,
) -> Result<()> {
    loop {
        let res = (|| -> Result<()> {
            let body = serde_json::to_string(&encode(collect()?)?)?;
            let Some(q) = &buffer else {
                return send(&addr, &key, &body, None, false);
            };
            let ms = buffer::now()?;
            if let Err(e) = send(&addr, &key, &body, Some(ms), false) {
                if let Err(buf_err) = q.save(ms, &body) {
                    return Err(format!("{e}; buffer save: {buf_err}").into());
                }
                return Err(e);
            }
            q.drain(|stamp, data| send(&addr, &key, data, Some(stamp), true))
        })();
        if env::args().any(|v| v == "--once") {
            return res;
        }
        if let Err(e) = res {
            rustmon::log_event("WARN", "collector", &format!("{e}"));
        }
        thread::sleep(Duration::from_secs(interval - 1))
    }
}
