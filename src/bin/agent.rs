// Linux collector. No shell expansion or remote commands.
use rustmon::{
    protocol::{Metric, Snapshot, Unit},
    secret, Report,
};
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
fn disk(flags: &str) -> Result<f64> {
    let out = Command::new("df")
        .args([flags, "/"])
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
fn uptime(text: &str) -> Option<f64> {
    let s = text.split_whitespace().next()?.parse::<f64>().ok()?;
    (0.0..=1e15).contains(&s).then_some(s)
}
fn pressure(text: &str) -> Option<f64> {
    let line = text.lines().find(|s| s.starts_with("some "))?;
    let v = line
        .split_whitespace()
        .find_map(|f| f.strip_prefix("avg60="))?
        .parse::<f64>()
        .ok()?;
    (0.0..=100.).contains(&v).then_some(v)
}
fn configured_units(s: &str) -> Result<Vec<&str>> {
    let mut names = Vec::new();
    for name in s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !rustmon::valid_id(name)
            || !name.ends_with(".service")
            || name.len() > 80
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || names.contains(&name)
            || names.len() >= 16
        {
            return Err("expected up to 16 unique Linux .service names".into());
        }
        names.push(name);
    }
    Ok(names)
}
fn unit_status(name: &str) -> Option<f64> {
    // Only query configured units. Missing systemd or timeouts produce UNKNOWN.
    let output = Command::new("timeout")
        .args(["1s", "systemctl", "is-active", "--", name])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    match std::str::from_utf8(&output.stdout).ok()?.trim() {
        "active" => Some(0.),
        "failed" | "inactive" => Some(100.),
        "activating" | "deactivating" | "reloading" => Some(80.),
        _ => None,
    }
}
fn enrich_linux(s: &mut Snapshot) -> Result<()> {
    let seconds = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|t| uptime(&t));
    s.metrics.push(Metric {
        id: "Uptime".into(),
        unit: Unit::Seconds,
        value: seconds,
        limits: None,
    });
    let mut inode = Metric::usage("Inodes.root", 0.);
    inode.value = disk("-Pi").ok().filter(|v| (0.0..=100.).contains(v));
    s.metrics.push(inode);
    for resource in ["cpu", "memory", "io"] {
        let path = format!("/proc/pressure/{resource}");
        if let Ok(text) = fs::read_to_string(path) {
            let mut m = Metric::usage(&format!("PSI.{resource}.avg60"), 0.);
            m.value = pressure(&text);
            m.limits = None;
            s.metrics.push(m);
        }
    }
    let config = env::var("LINUX_SERVICES").unwrap_or_default();
    let units = configured_units(&config)?;
    let readings = thread::scope(|scope| {
        let jobs: Vec<_> = units
            .iter()
            .map(|name| scope.spawn(move || unit_status(name)))
            .collect();
        jobs.into_iter()
            .map(|job| job.join().ok().flatten())
            .collect::<Vec<_>>()
    });
    for (name, value) in units.into_iter().zip(readings) {
        let mut m = Metric::usage(&format!("Systemd.{name}.unavailable"), 0.);
        m.value = value;
        s.metrics.push(m);
    }
    Ok(())
}
fn encode(r: Report) -> Result<serde_json::Value> {
    if !r.valid() {
        return Err("invalid report".into());
    }
    match env::var("AGENT_PROTOCOL").as_deref().unwrap_or("2") {
        "1" => Ok(serde_json::to_value(r)?),
        "2" => {
            let mut s = Snapshot::from(r);
            enrich_linux(&mut s)?;
            if !s.valid() {
                return Err("invalid Linux snapshot".into());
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
        disk: disk("-P")?,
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
    configured_units(&env::var("LINUX_SERVICES").unwrap_or_default())?;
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
#[test]
fn parse_memory() {
    assert_eq!(
        memory("MemTotal: 4000 kB\nMemAvailable: 1000 kB").unwrap(),
        75.
    );
    assert!(memory("").is_err())
}
#[test]
fn linux_parse_optional_sensors() {
    assert_eq!(uptime("123.40 333.5\n"), Some(123.4));
    for s in ["", "NaN", "-1", "inf"] {
        assert_eq!(uptime(s), None);
    }
    assert_eq!(
        pressure("some avg10=0 avg60=1.24 avg300=0 total=3\nfull avg60=0"),
        Some(1.24)
    );
    for s in ["full avg60=1", "some avg60=101", "some avg10=0"] {
        assert_eq!(pressure(s), None);
    }
}
#[test]
fn linux_service_selection_is_bounded() {
    assert_eq!(configured_units("a.service, b.service").unwrap().len(), 2);
    for s in [
        "x",
        "a.service,a.service",
        "-x.service",
        "*.service",
        "a/b.service",
    ] {
        assert!(configured_units(s).is_err());
    }
    let many = (0..17)
        .map(|i| format!("a{i}.service"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(configured_units(&many).is_err());
}
