//! Native Windows metrics. No shell, WMI or administrator access required.
use super::*;
use rustmon::protocol::Limits;
use windows_sys::Win32::{
    Foundation::FILETIME,
    Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives},
    System::{
        Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS},
        SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::GetSystemTimes,
    },
};

fn ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}
fn cpu() -> Result<(u64, u64)> {
    let (mut idle, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: each pointer refers to a separate initialized output buffer.
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Windows includes idle time in the kernel counter.
    Ok((ticks(kernel) + ticks(user), ticks(idle)))
}
fn usage(total: u64, free: u64) -> Option<f64> {
    (total > 0 && free <= total).then(|| 100. * (total - free) as f64 / total as f64)
}
fn root(letter: u8) -> [u16; 4] {
    [letter as u16, 58, 92, 0]
}
fn disk(letter: u8) -> Option<f64> {
    let (mut free, mut total) = (0, 0);
    // SAFETY: root is a NUL-terminated UTF-16 drive path and the final output is optional.
    if unsafe {
        GetDiskFreeSpaceExW(
            root(letter).as_ptr(),
            &mut free,
            &mut total,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return None;
    }
    usage(total, free)
}
fn system_drive() -> Result<u8> {
    let drive = env::var("SystemDrive")?;
    match drive.as_bytes() {
        [letter, b':'] if letter.is_ascii_alphabetic() => Ok(letter.to_ascii_uppercase()),
        _ => Err("invalid SystemDrive".into()),
    }
}
pub(super) fn validate() -> Result<()> {
    system_drive().map(|_| ())
}
pub(super) fn collect() -> Result<Report> {
    sample(env::var("SITE")?, env::var("MONITOR_HOST")?)
}
fn sample(site: String, host: String) -> Result<Report> {
    let system = system_drive()?;
    let before = cpu()?;
    thread::sleep(Duration::from_secs(1));
    let after = cpu()?;
    let load = usage(
        after.0.checked_sub(before.0).ok_or("cpu counter reset")?,
        after.1.checked_sub(before.1).ok_or("idle counter reset")?,
    )
    .ok_or("invalid CPU interval")?;
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: buffer length is set per GlobalMemoryStatusEx's contract.
    if unsafe { GlobalMemoryStatusEx(&mut mem) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut services = std::collections::BTreeMap::new();
    // SAFETY: GetLogicalDrives takes no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut complete = mask != 0;
    for letter in b'A'..=b'Z' {
        if letter == system || mask & (1u32 << (letter - b'A')) == 0 {
            continue;
        }
        // SAFETY: root lives through this call. Only fixed disks (DRIVE_FIXED) are sampled.
        if unsafe { GetDriveTypeW(root(letter).as_ptr()) } == 3 {
            if let Some(value) = disk(letter) {
                services.insert(format!("Volume.{}", letter as char), value);
            } else {
                complete = false;
            }
        }
    }
    Ok(Report {
        site,
        host,
        cpu: load,
        memory: usage(mem.ullTotalPhys, mem.ullAvailPhys).ok_or("invalid RAM")?,
        disk: disk(system).ok_or("system volume unavailable")?,
        services: complete.then_some(services),
    })
}
pub(super) fn enrich(s: &mut Snapshot) -> Result<()> {
    // SAFETY: GetTickCount64 takes no arguments.
    let seconds = unsafe { GetTickCount64() } as f64 / 1000.;
    s.metrics.push(Metric {
        id: "Uptime".into(),
        unit: Unit::Seconds,
        value: Some(seconds),
        limits: None,
        summary: None,
        perfdata: None,
        state_override: None,
    });
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: status is a writable output buffer.
    if unsafe { GetSystemPowerStatus(&mut status) } == 0 {
        s.complete = false;
    } else if status.BatteryFlag != 128 {
        s.metrics.push(Metric {
            id: "Battery".into(),
            unit: Unit::Percent,
            value: (status.BatteryLifePercent <= 100).then_some(status.BatteryLifePercent as f64),
            limits: Some(Limits {
                warn: 25.,
                crit: 10.,
            }),
            summary: None,
            perfdata: None,
            state_override: None,
        });
    }
    if env::var("AGENT_INVENTORY").as_deref() != Ok("0") {
        let mut mem = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        // SAFETY: dwLength initialized to size_of::<MEMORYSTATUSEX>().
        let mem_mb = if unsafe { GlobalMemoryStatusEx(&mut mem) } != 0 {
            mem.ullTotalPhys / (1024 * 1024)
        } else {
            0
        };
        s.inventory = Some(serde_json::json!({
            "hardware": {
                "arch": std::env::consts::ARCH,
                "memory_total_mb": mem_mb
            },
            "software": {
                "os": "Windows",
                "agent_version": env!("CARGO_PKG_VERSION"),
                "protocol": 2
            }
        }));
    }
    Ok(())
}
#[test]
fn percent_used() {
    assert_eq!(usage(400, 100), Some(75.));
    assert_eq!(usage(0, 0), None);
    assert_eq!(usage(1, 2), None);
}
#[test]
fn native_snapshot() {
    let mut s = Snapshot::from(sample("lab".into(), "windows-test".into()).unwrap());
    enrich(&mut s).unwrap();
    assert!(s.valid());
    assert!(s.metrics.iter().any(|m| m.id == "Uptime"));
}
