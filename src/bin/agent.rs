// Shared agent transport. No shell expansion or remote commands.
use rustmon::{
    protocol::{Metric, Snapshot, Unit},
    secret, Report,
};
use std::{
    env, fs,
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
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
#[cfg(windows)]
mod win_service;
use platform::collect;
mod buffer;
mod plugins;

pub(crate) static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
pub(crate) fn log_service_warn(msg: &str) {
    rustmon::log_event("WARN", "service", msg);
}

fn sanitize_host_id(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(100)
        .collect();
    if clean.is_empty() {
        "host".into()
    } else {
        clean
    }
}

fn default_env_file_path() -> PathBuf {
    let args: Vec<String> = env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--config") {
        if let Some(p) = args.get(pos + 1) {
            return PathBuf::from(p);
        }
    }
    if let Ok(p) = env::var("AGENT_CONFIG") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    #[cfg(windows)]
    {
        win_service::default_env_path()
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hwmonitoring/agent.env")
    }
}

pub(crate) fn load_env_file() {
    let path = default_env_file_path();
    if let Ok(text) = fs::read_to_string(&path) {
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    continue;
                }
                let val = v.trim();
                let clean = val
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                    .unwrap_or(val);
                if env::var_os(key).is_none_or(|cur| cur.is_empty()) && !clean.is_empty() {
                    env::set_var(key, clean);
                }
            }
        }
    }
    if env::var_os("SITE").is_none_or(|v| v.is_empty()) {
        env::set_var("SITE", "default");
    }
    if env::var_os("MONITOR_HOST").is_none_or(|v| v.is_empty()) {
        let detected = env::var("COMPUTERNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| fs::read_to_string("/etc/hostname").ok())
            .or_else(|| env::var("HOSTNAME").ok())
            .unwrap_or_else(|| "host".into());
        env::set_var("MONITOR_HOST", sanitize_host_id(&detected));
    }
    if env::var_os("BUFFER_DIR").is_none_or(|v| v.is_empty()) {
        #[cfg(windows)]
        let state_dir = env::var("ProgramData")
            .map(|p| PathBuf::from(p).join("AntiHWmonitoring\\buffer"))
            .unwrap_or_else(|_| PathBuf::from("C:\\ProgramData\\AntiHWmonitoring\\buffer"));
        #[cfg(not(windows))]
        let state_dir = PathBuf::from("/var/lib/hwmonitoring");
        if Path::new(&state_dir).is_dir() {
            env::set_var("BUFFER_DIR", state_dir);
        }
    }
}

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
#[derive(Debug)]
pub(crate) enum SendError {
    Transient(String),
    Permanent(String),
}
impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(m) | Self::Permanent(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for SendError {}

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
    let mut s = stream.ok_or_else(|| SendError::Transient("server unreachable".into()))?;
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    s.set_write_timeout(Some(Duration::from_secs(8)))?;
    write!(s,"POST /api/{route} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len())?;
    let mut response = String::new();
    s.take(4096).read_to_string(&mut response)?;
    let code = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1));
    match code {
        Some("204") => Ok(()),
        Some("400" | "413" | "422") => Err(Box::new(SendError::Permanent(format!(
            "permanent ingest rejection ({})",
            code.unwrap_or("4xx")
        )))),
        other => Err(Box::new(SendError::Transient(format!(
            "ingest failed ({})",
            other.unwrap_or("eof")
        )))),
    }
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

pub(crate) fn run_agent_loop() -> Result<()> {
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
            if STOP_REQUESTED.load(Ordering::Relaxed) {
                break;
            }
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

fn main() -> Result<()> {
    #[cfg(windows)]
    {
        let args: Vec<String> = env::args().collect();
        match args.get(1).map(String::as_str) {
            Some("configure") => return win_service::configure_from_args(&args[2..]),
            Some("service") => return win_service::run_service(),
            Some("setup-gui") => return win_service::run_setup_gui(),
            None if env::var_os("SERVER_ADDR").is_none_or(|v| v.is_empty())
                && env::var_os("AGENT_MODE").is_none_or(|v| v.is_empty())
                && !win_service::default_env_path().is_file() =>
            {
                return win_service::run_setup_gui();
            }
            _ => {}
        }
    }
    load_env_file();
    run_agent_loop()
}

fn send_inventory(addr: &str, key: &str, body: &str) {
    use std::net::ToSocketAddrs;
    let Ok(addrs) = addr.to_socket_addrs() else {
        return;
    };
    let mut stream = None;
    for dest in addrs.take(2) {
        if let Ok(s) = TcpStream::connect_timeout(&dest, Duration::from_secs(4)) {
            stream = Some(s);
            break;
        }
    }
    let Some(mut s) = stream else { return };
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(8)));
    let _ = write!(
        s,
        "POST /api/inventory HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut response = String::new();
    let _ = s.take(1024).read_to_string(&mut response);
}

fn push_loop(
    addr: String,
    key: String,
    interval: u64,
    buffer: Option<buffer::Buffer>,
) -> Result<()> {
    let mut last_inv_sent: Option<std::time::Instant> = None;
    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        let res = (|| -> Result<()> {
            let report = collect()?;
            let site = report.site.clone();
            let host = report.host.clone();
            let body = serde_json::to_string(&encode(report)?)?;
            let is_once = env::args().any(|v| v == "--once");
            let Some(q) = &buffer else {
                send(&addr, &key, &body, None, false)?;
                if !is_once
                    && last_inv_sent.is_none_or(|t| t.elapsed() >= Duration::from_secs(14_400))
                {
                    if let Some(inv_body) = platform::full_inventory_json(&site, &host) {
                        if let Ok(inv_str) = serde_json::to_string(&inv_body) {
                            if inv_str.len() <= 250_000 {
                                send_inventory(&addr, &key, &inv_str);
                            }
                            last_inv_sent = Some(std::time::Instant::now());
                        }
                    } else {
                        last_inv_sent = Some(std::time::Instant::now());
                    }
                }
                return Ok(());
            };
            let ms = buffer::now()?;
            if let Err(e) = send(&addr, &key, &body, Some(ms), false) {
                let permanent = e
                    .downcast_ref::<SendError>()
                    .is_some_and(|se| matches!(se, SendError::Permanent(_)));
                if !permanent {
                    if let Err(buf_err) = q.save(ms, &body) {
                        return Err(format!("{e}; buffer save: {buf_err}").into());
                    }
                }
                return Err(e);
            }
            if !is_once && last_inv_sent.is_none_or(|t| t.elapsed() >= Duration::from_secs(14_400))
            {
                if let Some(inv_body) = platform::full_inventory_json(&site, &host) {
                    if let Ok(inv_str) = serde_json::to_string(&inv_body) {
                        if inv_str.len() <= 250_000 {
                            send_inventory(&addr, &key, &inv_str);
                        }
                        last_inv_sent = Some(std::time::Instant::now());
                    }
                } else {
                    last_inv_sent = Some(std::time::Instant::now());
                }
            }
            q.drain(
                |stamp, data| match send(&addr, &key, data, Some(stamp), true) {
                    Ok(()) => Ok(()),
                    Err(e)
                        if e.downcast_ref::<SendError>()
                            .is_some_and(|se| matches!(se, SendError::Permanent(_))) =>
                    {
                        rustmon::log_event(
                            "WARN",
                            "collector",
                            &format!("dropped buffered report: {e}"),
                        );
                        Ok(())
                    }
                    Err(e) => Err(e),
                },
            )
        })();
        if env::args().any(|v| v == "--once") {
            return res;
        }
        if let Err(e) = res {
            rustmon::log_event("WARN", "collector", &format!("{e}"));
        }
        for _ in 0..interval.saturating_sub(1) {
            if STOP_REQUESTED.load(Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}
