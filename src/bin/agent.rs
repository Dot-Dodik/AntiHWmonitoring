// Linux collector. No shell expansion or remote commands.
use rustmon::{protocol::Snapshot, secret, Report};
use std::{
    env, fs,
    io::{Read, Write},
    net::TcpStream,
    process::Command,
    thread,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn cpu() -> Result<(u64, u64, u64)> {
    let s = fs::read_to_string("/proc/stat")?;
    let v = s
        .lines()
        .next()
        .ok_or("cpu missing")?
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse::<u64>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if v.len() < 5 {
        return Err("cpu fields".into());
    }
    Ok((v.iter().sum(), v[3] + v[4], v[4]))
}
fn memory(s: &str) -> Result<f64> {
    let kb = |key: &str| -> Result<f64> {
        Ok(s.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .ok_or("memory missing")?
            .parse()?)
    };
    Ok(100. * (1. - kb("MemAvailable:")? / kb("MemTotal:")?))
}
fn disk() -> Result<f64> {
    let out = Command::new("df")
        .args(["-P", "/"])
        .env("LC_ALL", "C")
        .output()?;
    if !out.status.success() {
        return Err("df failed".into());
    }
    Ok(std::str::from_utf8(&out.stdout)?
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().nth(4))
        .ok_or("disk missing")?
        .trim_end_matches('%')
        .parse()?)
}
fn encode(r: Report) -> Result<serde_json::Value> {
    if !r.valid() {
        return Err("invalid report".into());
    }
    match env::var("AGENT_PROTOCOL").as_deref().unwrap_or("2") {
        "1" => Ok(serde_json::to_value(r)?),
        "2" => Ok(serde_json::to_value(Snapshot::from(r))?),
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
fn collect() -> Result<Report> {
    let a = cpu()?;
    thread::sleep(Duration::from_secs(1));
    let b = cpu()?;
    let elapsed = b.0.saturating_sub(a.0).max(1) as f64;
    let mut services = std::collections::BTreeMap::new();
    services.insert(
        "CPU.iowait".into(),
        (100. * b.2.saturating_sub(a.2) as f64 / elapsed).min(100.),
    );
    let info = fs::read_to_string("/proc/meminfo")?;
    let kb = |name: &str| {
        info.lines()
            .find(|l| l.starts_with(name))?
            .split_whitespace()
            .nth(1)?
            .parse::<f64>()
            .ok()
    };
    if let (Some(total), Some(free)) = (kb("SwapTotal:"), kb("SwapFree:")) {
        if total > 0. {
            services.insert("Swap".into(), 100. * (1. - free / total));
        }
    }
    Ok(Report {
        host: env::var("MONITOR_HOST")?,
        site: env::var("SITE")?,
        cpu: 100. * (1. - b.1.saturating_sub(a.1) as f64 / elapsed),
        memory: memory(&info)?,
        disk: disk()?,
        services: Some(services),
    })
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
                    collect().ok()
                })
                .await
                .ok()
                .flatten()
                .and_then(|r| encode(r).ok());
                r.map(Json).ok_or(StatusCode::SERVICE_UNAVAILABLE)
            }
        }),
    );
    let addr = env::var("PULL_BIND").unwrap_or("127.0.0.1:9876".into());
    axum::serve(tokio::net::TcpListener::bind(addr).await?, router).await?;
    Ok(())
}
fn main() -> Result<()> {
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
#[test]
fn parse_memory() {
    assert_eq!(
        memory("MemTotal: 4000 kB\nMemAvailable: 1000 kB").unwrap(),
        75.
    );
    assert!(memory("").is_err())
}
