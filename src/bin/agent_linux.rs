use super::*;
use std::{fs, process::Command};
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
#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
mod native_vfs {
    #[allow(dead_code)]
    #[repr(C)]
    struct Statvfs {
        f_bsize: u64,
        f_frsize: u64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: u64,
        f_flag: u64,
        f_namemax: u64,
        __f_spare: [i32; 6],
    }
    extern "C" {
        fn statvfs(path: *const std::ffi::c_char, buf: *mut Statvfs) -> i32;
    }
    pub fn root_usage(inodes: bool) -> Option<f64> {
        let mut vfs = std::mem::MaybeUninit::<Statvfs>::zeroed();
        let path = b"/\0";
        // SAFETY: path is NUL-terminated and vfs points to writable Statvfs storage.
        let rc = unsafe { statvfs(path.as_ptr().cast(), vfs.as_mut_ptr()) };
        if rc != 0 {
            return None;
        }
        // SAFETY: statvfs returned 0 and initialized vfs.
        let vfs = unsafe { vfs.assume_init() };
        if inodes {
            if vfs.f_files == 0 || vfs.f_ffree > vfs.f_files {
                return None;
            }
            let used = vfs.f_files - vfs.f_ffree;
            Some((100.0 * used as f64 / vfs.f_files as f64).clamp(0.0, 100.0))
        } else {
            if vfs.f_blocks == 0 || vfs.f_bfree > vfs.f_blocks {
                return None;
            }
            let used = vfs.f_blocks - vfs.f_bfree;
            let avail_total = used.saturating_add(vfs.f_bavail);
            if avail_total == 0 {
                return None;
            }
            Some((100.0 * used as f64 / avail_total as f64).clamp(0.0, 100.0))
        }
    }
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")))]
mod native_vfs {
    pub fn root_usage(_inodes: bool) -> Option<f64> {
        None
    }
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
fn root_disk(inodes: bool) -> Result<f64> {
    if let Some(v) = native_vfs::root_usage(inodes) {
        return Ok(v);
    }
    disk(if inodes { "-Pi" } else { "-P" })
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
pub(super) fn full_inventory_json(_site: &str, _host: &str) -> Option<serde_json::Value> {
    None
}
pub(super) fn enrich(s: &mut Snapshot) -> Result<()> {
    let seconds = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|t| uptime(&t));
    s.metrics.push(Metric {
        id: "Uptime".into(),
        unit: Unit::Seconds,
        value: seconds,
        limits: None,
        summary: None,
        perfdata: None,
        state_override: None,
    });
    let mut inode = Metric::usage("Inodes.root", 0.);
    inode.value = root_disk(true).ok().filter(|v| (0.0..=100.).contains(v));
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
    if env::var("AGENT_INVENTORY").as_deref() != Ok("0") {
        let os_name = fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|t| {
                t.lines()
                    .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                    .map(|v| v.trim_matches('"').to_string())
            })
            .unwrap_or_else(|| "Linux".into());
        let cpu_cores = fs::read_to_string("/proc/cpuinfo")
            .ok()
            .map(|t| t.lines().filter(|l| l.starts_with("processor")).count())
            .unwrap_or(0);
        s.inventory = Some(serde_json::json!({
            "hardware": {
                "arch": std::env::consts::ARCH,
                "logical_cpus": cpu_cores
            },
            "software": {
                "os": os_name,
                "agent_version": env!("CARGO_PKG_VERSION"),
                "protocol": 2
            }
        }));
    }
    Ok(())
}
pub(super) fn collect() -> Result<Report> {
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
        disk: root_disk(false)?,
        services: Some(services),
    })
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
pub(super) fn validate() -> Result<()> {
    configured_units(&env::var("LINUX_SERVICES").unwrap_or_default())?;
    Ok(())
}
#[test]
fn linux_root_disk_reading() {
    let usage = root_disk(false).unwrap();
    assert!((0.0..=100.0).contains(&usage));
}
