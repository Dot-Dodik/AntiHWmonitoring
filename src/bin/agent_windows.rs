//! Native Windows metrics and adopted hardware/system/network collectors.
use super::*;
use rustmon::protocol::Limits;
use std::collections::HashSet;
use std::sync::{
    atomic::{AtomicBool, Ordering as AtomicOrdering},
    OnceLock, RwLock,
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
        QueryDosDeviceW,
    },
    System::{
        Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS},
        SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::GetSystemTimes,
    },
};

mod win_sensors;

use win_sensors::hardware::{
    build_hardware_metrics, load_or_probe_dynamic_sensors, load_or_probe_installed_packages,
    load_or_probe_static_hw, probe_dynamic_sensors, probe_static_hw, read_cpu_static_info,
    DynamicSensorCache, StaticHwCache,
};
use win_sensors::system_net::{
    build_full_inventory_json, build_inventory_json, build_system_and_net_metrics,
    load_or_probe_os_office, load_or_probe_ping, probe_os_office_remote, probe_ping_now,
    OsOfficeLicenseCache, PingCacheSnapshot,
};
use win_sensors::{clean_text, enforce_snapshot_budget, now_unix_secs, push_unique_metric, wide};

#[derive(Clone, Default)]
struct ProbeSnapshot {
    static_hw: StaticHwCache,
    dyn_sensors: DynamicSensorCache,
    os_office: OsOfficeLicenseCache,
    ping: PingCacheSnapshot,
    static_at: i64,
    dyn_at: i64,
    ping_at: i64,
}

struct ProbeHub {
    state: RwLock<ProbeSnapshot>,
    refreshing: AtomicBool,
}

static PROBE_HUB: OnceLock<ProbeHub> = OnceLock::new();

fn fast_only_mode() -> bool {
    cfg!(test) || env::var("AGENT_FAST_ONLY").as_deref() == Ok("1")
}

fn one_shot_mode() -> bool {
    env::args().any(|a| matches!(a.as_str(), "--once" | "--print-report"))
}

fn run_initial_probes_parallel() -> ProbeSnapshot {
    if fast_only_mode() {
        return ProbeSnapshot::default();
    }
    let h_static = thread::spawn(load_or_probe_static_hw);
    let h_dyn = thread::spawn(load_or_probe_dynamic_sensors);
    let h_os = thread::spawn(load_or_probe_os_office);
    let ping_disabled = env::var("AGENT_PING").as_deref() == Ok("0");
    let h_ping = thread::spawn(move || {
        if ping_disabled {
            PingCacheSnapshot::default()
        } else {
            load_or_probe_ping()
        }
    });

    let now = now_unix_secs();
    ProbeSnapshot {
        static_hw: h_static.join().unwrap_or_default(),
        dyn_sensors: h_dyn.join().unwrap_or_default(),
        os_office: h_os.join().unwrap_or_default(),
        ping: h_ping.join().unwrap_or_default(),
        static_at: now,
        dyn_at: now,
        ping_at: now,
    }
}

fn probe_hub() -> &'static ProbeHub {
    PROBE_HUB.get_or_init(|| {
        let initial = run_initial_probes_parallel();
        let hub = ProbeHub {
            state: RwLock::new(initial),
            refreshing: AtomicBool::new(false),
        };
        if !fast_only_mode() && !one_shot_mode() {
            thread::spawn(|| loop {
                thread::sleep(Duration::from_secs(15));
                if crate::STOP_REQUESTED.load(AtomicOrdering::Relaxed) {
                    break;
                }
                refresh_hub_if_due();
            });
        }
        hub
    })
}

fn refresh_hub_if_due() {
    let Some(hub) = PROBE_HUB.get() else { return };
    if hub
        .refreshing
        .compare_exchange(false, true, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
        .is_err()
    {
        return;
    }
    let now = now_unix_secs();
    let (need_dyn, need_ping, need_static) = hub
        .state
        .read()
        .map(|s| {
            (
                now - s.dyn_at >= 20,
                env::var("AGENT_PING").as_deref() != Ok("0") && now - s.ping_at >= 55,
                now - s.static_at >= 14_400,
            )
        })
        .unwrap_or((false, false, false));

    if need_dyn {
        let fresh = probe_dynamic_sensors();
        if let Ok(raw) = serde_json::to_string(&fresh) {
            win_sensors::write_cache("win_dyn_sensors_v1.dat", &raw);
        }
        if let Ok(mut g) = hub.state.write() {
            g.dyn_sensors = fresh;
            g.dyn_at = now;
        }
    }
    if need_ping {
        let fresh = probe_ping_now();
        if let Ok(raw) = serde_json::to_string(&fresh) {
            win_sensors::write_cache("win_ping_v1.dat", &raw);
        }
        if let Ok(mut g) = hub.state.write() {
            g.ping = fresh;
            g.ping_at = now;
        }
    }
    if need_static {
        let fresh_hw = probe_static_hw();
        if let Ok(raw) = serde_json::to_string(&fresh_hw) {
            win_sensors::write_cache("win_static_hw_v1.dat", &raw);
        }
        let fresh_os = probe_os_office_remote();
        if let Ok(raw) = serde_json::to_string(&fresh_os) {
            win_sensors::write_cache("win_os_office_v1.dat", &raw);
        }
        if let Ok(mut g) = hub.state.write() {
            g.static_hw = fresh_hw;
            g.os_office = fresh_os;
            g.static_at = now;
        }
    }
    hub.refreshing.store(false, AtomicOrdering::Release);
}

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
fn disk_details(letter: u8) -> Option<(u64, u64, f64, String)> {
    let (mut free, mut total) = (0, 0);
    // SAFETY: root is a NUL-terminated UTF-16 drive path and total/free are initialized outputs.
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
    let pct = usage(total, free)?;
    let mut vol_name = [0u16; 128];
    let mut fs_name = [0u16; 32];
    // SAFETY: root and writable buffers are properly sized NUL-terminated UTF-16 buffers.
    let vok = unsafe {
        GetVolumeInformationW(
            root(letter).as_ptr(),
            vol_name.as_mut_ptr(),
            vol_name.len() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    let label = if vok != 0 {
        let end = vol_name.iter().position(|&c| c == 0).unwrap_or(0);
        let raw = String::from_utf16_lossy(&vol_name[..end])
            .trim()
            .to_string();
        if raw.is_empty() {
            "Local Disk".to_string()
        } else {
            raw
        }
    } else {
        "Local Disk".to_string()
    };
    Some((total, free, pct, label))
}

fn is_virtual_cloud_drive(letter: u8, label: &str) -> bool {
    let dos_w = wide(&format!("{}:", letter as char));
    let mut target = [0u16; 260];
    // SAFETY: dos_w is NUL-terminated UTF-16 and target receives the kernel device link.
    let tlen = unsafe { QueryDosDeviceW(dos_w.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
    if tlen > 0 {
        let slice = &target[..(tlen as usize).min(target.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let dev = String::from_utf16_lossy(&slice[..end]).to_ascii_lowercase();
        if dev.contains("winfsp")
            || dev.contains("dokan")
            || dev.contains("cbfs")
            || dev.contains("mup")
            || dev.contains("lanman")
            || dev.contains("dav")
            || !dev.starts_with(r"\device\harddiskvolume")
        {
            return true;
        }
    }
    let lbl = label.to_ascii_lowercase();
    lbl.contains('@')
        || lbl.contains("google drive")
        || lbl.contains("onedrive")
        || lbl.contains("dropbox")
}

fn disk(letter: u8) -> Option<f64> {
    disk_details(letter).map(|(_, _, pct, _)| pct)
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
        // SAFETY: root lives through this call. Only fixed physical disks are sampled.
        if unsafe { GetDriveTypeW(root(letter).as_ptr()) } == 3 {
            if let Some((_, _, value, label)) = disk_details(letter) {
                if !is_virtual_cloud_drive(letter, &label) {
                    services.insert(format!("Volume.{}", letter as char), value);
                }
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

fn format_uptime_summary(secs: f64) -> String {
    let total = secs.max(0.0) as u64;
    let days = total / 86_400;
    let hours = (total % 86_400) / 3600;
    let mins = (total % 3600) / 60;
    format!("Uptime: {days}d {hours}h {mins}m")
}

pub(super) fn enrich(s: &mut Snapshot) -> Result<()> {
    // SAFETY: GetTickCount64 takes no arguments.
    let seconds = unsafe { GetTickCount64() } as f64 / 1000.;
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: status is a writable output buffer.
    let pwr_ok = unsafe { GetSystemPowerStatus(&mut status) } != 0;
    if !pwr_ok {
        s.complete = false;
    }

    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: dwLength initialized to size_of::<MEMORYSTATUSEX>().
    let mem_ok = unsafe { GlobalMemoryStatusEx(&mut mem) } != 0;

    let cpu_static = read_cpu_static_info();
    let probe = probe_hub()
        .state
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();

    let cpu_val = s
        .metrics
        .iter()
        .find(|m| m.id == "CPU")
        .and_then(|m| m.value)
        .unwrap_or(0.0);

    // Enrich base metrics with rich Checkmk-style summaries & perfdata
    let phys_cores = if probe.static_hw.physical_cores > 0 {
        probe.static_hw.physical_cores
    } else {
        cpu_static.logical_cores
    };
    let sys_drive = system_drive().ok();
    for m in &mut s.metrics {
        match m.id.as_str() {
            "CPU" => {
                let temp_note = probe
                    .dyn_sensors
                    .cpu_temp_c
                    .map(|t| format!(" | Temp: {t}C"))
                    .unwrap_or_default();
                m.summary = Some(clean_text(
                    &format!(
                        "Total CPU: {cpu_val:.1}% | Core/Thread: {phys_cores}/{}{temp_note}",
                        cpu_static.logical_cores
                    ),
                    240,
                ));
                m.perfdata = Some(format!("cpu={cpu_val:.1}%;80;95;0;100"));
            }
            "Memory" if mem_ok && mem.ullTotalPhys > 0 => {
                let gib = 1024.0 * 1024.0 * 1024.0;
                let tot_g = mem.ullTotalPhys as f64 / gib;
                let used_g = mem.ullTotalPhys.saturating_sub(mem.ullAvailPhys) as f64 / gib;
                let pct = m.value.unwrap_or(0.0);
                let pf_tot = mem.ullTotalPageFile as f64 / gib;
                let pf_used =
                    mem.ullTotalPageFile.saturating_sub(mem.ullAvailPageFile) as f64 / gib;
                let pf_pct = if mem.ullTotalPageFile > 0 {
                    100.0 * pf_used / pf_tot
                } else {
                    0.0
                };
                m.summary = Some(clean_text(
                    &format!(
                        "RAM: {pct:.1}% - {used_g:.1} GiB of {tot_g:.1} GiB | Commit/Virtual: {pf_pct:.1}% - {pf_used:.1} GiB of {pf_tot:.1} GiB"
                    ),
                    260,
                ));
                m.perfdata = Some(format!(
                    "ram={pct:.1}%;80;95|used_gib={used_g:.2}|total_gib={tot_g:.2}"
                ));
            }
            "Filesystem /" => {
                if let Some((tot, free, pct, label)) = sys_drive.and_then(disk_details) {
                    let gib = 1024.0 * 1024.0 * 1024.0;
                    let letter = sys_drive.unwrap_or(b'C') as char;
                    m.summary = Some(clean_text(
                        &format!(
                            "Partition: {letter}: ({label}) | Used: {pct:.1}% | Free: {:.2} GiB | Total: {:.2} GiB",
                            free as f64 / gib,
                            tot as f64 / gib
                        ),
                        240,
                    ));
                    m.perfdata = Some(format!(
                        "used={pct:.1}%;80;95|total_gb={:.1}",
                        tot as f64 / gib
                    ));
                }
            }
            id if id.starts_with("Volume.") && id.len() == 8 => {
                let ch = id.as_bytes()[7];
                if let Some((tot, free, pct, label)) = disk_details(ch) {
                    let gib = 1024.0 * 1024.0 * 1024.0;
                    m.summary = Some(clean_text(
                        &format!(
                            "Partition: {}: ({label}) | Used: {pct:.1}% | Free: {:.2} GiB | Total: {:.2} GiB",
                            ch as char,
                            free as f64 / gib,
                            tot as f64 / gib
                        ),
                        240,
                    ));
                    m.perfdata = Some(format!(
                        "used={pct:.1}%;80;95|total_gb={:.1}",
                        tot as f64 / gib
                    ));
                }
            }
            _ => {}
        }
    }

    let mut used_ids: HashSet<String> = s.metrics.iter().map(|m| m.id.clone()).collect();
    push_unique_metric(
        &mut s.metrics,
        &mut used_ids,
        Metric {
            id: "Uptime".into(),
            unit: Unit::Seconds,
            value: Some(seconds),
            limits: None,
            summary: Some(format_uptime_summary(seconds)),
            perfdata: Some(format!("uptime={seconds:.0}s")),
            state_override: Some("OK".into()),
        },
    );

    if pwr_ok && status.BatteryFlag != 128 {
        let lvl = (status.BatteryLifePercent <= 100).then_some(status.BatteryLifePercent as f64);
        let pct_str = lvl
            .map(|v| format!("{v:.0}%"))
            .unwrap_or_else(|| "N/A".into());
        push_unique_metric(
            &mut s.metrics,
            &mut used_ids,
            Metric {
                id: "Battery".into(),
                unit: Unit::Percent,
                value: lvl,
                limits: Some(Limits {
                    warn: 25.,
                    crit: 10.,
                }),
                summary: Some(format!("Charge: {pct_str}")),
                perfdata: lvl.map(|v| format!("battery={v:.0}%;25;10")),
                state_override: None,
            },
        );
    }

    let ram_total_bytes = if mem_ok { mem.ullTotalPhys } else { 0 };
    let hw_metrics = build_hardware_metrics(
        &cpu_static,
        &probe.static_hw,
        &probe.dyn_sensors,
        cpu_val,
        ram_total_bytes,
        pwr_ok.then_some(&status),
    );
    for m in hw_metrics {
        push_unique_metric(&mut s.metrics, &mut used_ids, m);
    }

    let mode = env::var("AGENT_MODE").unwrap_or_else(|_| "push".into());
    let interval_secs = env::var("INTERVAL")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(60)
        .clamp(5, 120);
    let sys_metrics = build_system_and_net_metrics(
        &probe.os_office,
        &probe.dyn_sensors,
        &probe.ping,
        &mode,
        interval_secs,
    );
    for m in sys_metrics {
        push_unique_metric(&mut s.metrics, &mut used_ids, m);
    }

    if env::var("AGENT_INVENTORY").as_deref() != Ok("0") {
        let mem_mb = if mem_ok {
            mem.ullTotalPhys / (1024 * 1024)
        } else {
            0
        };
        s.inventory = Some(build_inventory_json(
            &cpu_static,
            &probe.static_hw,
            &probe.dyn_sensors,
            &probe.os_office,
            mem_mb,
        ));
    }

    enforce_snapshot_budget(s);
    Ok(())
}

pub fn full_inventory_json(site: &str, host: &str) -> Option<serde_json::Value> {
    if env::var("AGENT_INVENTORY").as_deref() == Ok("0") {
        return None;
    }
    let cpu_static = read_cpu_static_info();
    let static_hw = load_or_probe_static_hw();
    let dyn_sensors = load_or_probe_dynamic_sensors();
    let os_info = load_or_probe_os_office();
    let packages = load_or_probe_installed_packages();
    let mut mem = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: MEMORYSTATUSEX is properly initialized with dwLength.
    let mem_ok = unsafe { GlobalMemoryStatusEx(&mut mem) != 0 };
    let mem_mb = if mem_ok {
        mem.ullTotalPhys / (1024 * 1024)
    } else {
        0
    };
    let inv = build_full_inventory_json(
        &cpu_static,
        &static_hw,
        &dyn_sensors,
        &os_info,
        mem_mb,
        packages,
    );
    Some(serde_json::json!({
        "site": site,
        "host": host,
        "inventory": inv
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use win_sensors::hardware::{map_jedec_ram_brand, parse_crystaldiskinfo_content};
    use win_sensors::system_net::parse_windows_ping_output;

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
        for required in [
            "CPU",
            "Memory",
            "Filesystem /",
            "Uptime",
            "CPU_Info",
            "FAN_Health",
            "Health_RAM",
            "Health_Battery",
            "Agent_Status",
        ] {
            assert!(
                s.metrics.iter().any(|m| m.id == required),
                "missing metric {required}"
            );
        }
        let body = serde_json::to_vec(&s).unwrap();
        assert!(
            body.len() <= 16384,
            "snapshot exceeded 16 KiB: {}",
            body.len()
        );
    }

    #[test]
    fn parsers_handle_ping_cdi_and_jedec() {
        let ping_en = "Pinging 8.8.8.8 with 32 bytes of data:\r\nReply from 8.8.8.8: bytes=32 time=28ms TTL=117\r\nReply from 8.8.8.8: bytes=32 time<1ms TTL=117\r\nPackets: Sent = 2, Received = 2, Lost = 0 (0% loss),\r\nMinimum = 1ms, Maximum = 28ms, Average = 14ms";
        let p = parse_windows_ping_output(ping_en, 2, 100);
        assert_eq!(
            (p.tx, p.rx, p.min_ms, p.max_ms, p.avg_ms),
            (2, 2, 1.0, 28.0, 14.0)
        );

        assert_eq!(map_jedec_ram_brand("0A94"), "V-GeN");
        assert_eq!(map_jedec_ram_brand("802C"), "Micron");

        let cdi = "\
-- Disk List --
 (01) KINGSTON SNV2S250G : 250.0 GB [0/0/0, sa]
----------------------------------------------------------------------------
           Model : KINGSTON SNV2S250G
       Disk Size : 250.0 GB (8.4/137.4/250.0/250.0)
       Interface : NVM Express
   Health Status : Good (89 %)
     Temperature : 54 C (129 F)
  Power On Hours : 8908 hours
Total Host Reads : 24420 GB
Total Host Writes : 21220 GB
";
        let disks = parse_crystaldiskinfo_content(cdi);
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].model, "KINGSTON SNV2S250G");
        assert_eq!(disks[0].dtype, "NVMe");
        assert_eq!(disks[0].health_pct, 89);
        assert_eq!(disks[0].temp_c, 54);
        assert_eq!(disks[0].poh, 8908);
        assert_eq!(disks[0].state_str, "OK");
    }
}
