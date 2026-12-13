// Linux collector. No shell expansion or remote commands.
use rustmon::{secret, Report};
use std::{
    env, fs,
    io::{Read, Write},
    net::TcpStream,
    process::Command,
    thread,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn cpu() -> Result<(u64, u64)> {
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
    Ok((v.iter().sum(), v[3] + v[4]))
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
fn send(addr: &str, key: &str, r: &Report) -> Result<()> {
    if !r.valid() {
        return Err("invalid report".into());
    }
    let body = serde_json::to_string(r)?;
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
fn main() -> Result<()> {
    let addr = env::var("SERVER_ADDR")?;
    if addr.contains(char::is_whitespace) {
        return Err("invalid server".into());
    }
    let key = secret("AGENT_TOKEN");
    let site = env::var("SITE")?;
    let host = env::var("MONITOR_HOST")?;
    let interval = env::var("INTERVAL")
        .unwrap_or("60".into())
        .parse::<u64>()?
        .clamp(5, 120);
    loop {
        let run = || -> Result<()> {
            let a = cpu()?;
            thread::sleep(Duration::from_secs(1));
            let b = cpu()?;
            let cpu = 100.
                * (1. - b.1.saturating_sub(a.1) as f64 / b.0.saturating_sub(a.0).max(1) as f64);
            send(
                &addr,
                &key,
                &Report {
                    host: host.clone(),
                    site: site.clone(),
                    cpu,
                    memory: memory(&fs::read_to_string("/proc/meminfo")?)?,
                    disk: disk()?,
                },
            )
        };
        let res = run();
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
