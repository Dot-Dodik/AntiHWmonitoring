//! Windows OS/License, Office, Remote Access ID, Network NIC rate, ICMP Ping
//! rolling monitor, Agent_Status, and HW/SW Inventory builders.

use super::hardware::{CpuStaticInfo, DynamicSensorCache, StaticHwCache};
use super::{
    clean_text, hklm_root, now_unix_secs, read_fresh_cache, reg_enum_subkeys, reg_read_string,
    run_command_timeout, write_cache,
};
use rustmon::protocol::{Limits, Metric, Unit};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsOfficeLicenseCache {
    pub os_product: String,
    pub os_version: String,
    pub os_arch: String,
    pub os_build: String,
    pub os_license: String,
    pub os_key: String,
    pub os_licensed: bool,
    pub office_summary: String,
    pub office_warn: bool,
    pub remote_summary: String,
}

#[derive(Debug, Clone)]
struct PrevNic {
    rx: u64,
    tx: u64,
    at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingSample {
    pub ts: i64,
    pub tx: u32,
    pub rx: u32,
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
}

#[derive(Debug, Clone)]
pub struct PingTarget {
    pub service_name: String,
    pub ip: String,
    pub label: String,
    pub warn_ms: f64,
    pub crit_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingCacheSnapshot {
    pub ts: i64,
    pub gateway: String,
    pub latest: Vec<(String, PingSample)>,
}

static NIC_PREV: OnceLock<Mutex<HashMap<String, PrevNic>>> = OnceLock::new();
static PING_HISTORY: OnceLock<Mutex<HashMap<String, VecDeque<PingSample>>>> = OnceLock::new();

fn nic_prev_map() -> &'static Mutex<HashMap<String, PrevNic>> {
    NIC_PREV.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ping_history_map() -> &'static Mutex<HashMap<String, VecDeque<PingSample>>> {
    PING_HISTORY.get_or_init(|| {
        let mut map = HashMap::new();
        if let Some(raw) = read_fresh_cache("win_ping_history_v1.dat", 86_400) {
            if let Ok(saved) = serde_json::from_str::<HashMap<String, Vec<PingSample>>>(&raw) {
                let cutoff = now_unix_secs() - 86_400;
                for (ip, arr) in saved {
                    let q: VecDeque<PingSample> =
                        arr.into_iter().filter(|s| s.ts >= cutoff).collect();
                    if !q.is_empty() {
                        map.insert(ip, q);
                    }
                }
            }
        }
        Mutex::new(map)
    })
}

pub fn load_or_probe_os_office() -> OsOfficeLicenseCache {
    if let Some(raw) = read_fresh_cache("win_os_office_v1.dat", 14_400) {
        if let Ok(parsed) = serde_json::from_str::<OsOfficeLicenseCache>(&raw) {
            return parsed;
        }
    }
    let fresh = probe_os_office_remote();
    if let Ok(raw) = serde_json::to_string(&fresh) {
        write_cache("win_os_office_v1.dat", &raw);
    }
    fresh
}

pub fn probe_os_office_remote() -> OsOfficeLicenseCache {
    let mut product = reg_read_string(
        hklm_root(),
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "ProductName",
    )
    .unwrap_or_else(|| "Microsoft Windows".to_string());
    let ver = reg_read_string(
        hklm_root(),
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "DisplayVersion",
    )
    .or_else(|| {
        reg_read_string(
            hklm_root(),
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "ReleaseId",
        )
    })
    .unwrap_or_else(|| "N/A".to_string());
    let build = reg_read_string(
        hklm_root(),
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    )
    .unwrap_or_else(|| "N/A".to_string());
    if let Ok(bn) = build.parse::<u32>() {
        if bn >= 22000 && product.contains("Windows 10") {
            product = product.replace("Windows 10", "Windows 11");
        }
    }
    let base_os = if product.contains("Windows 11") {
        "Windows 11"
    } else if product.contains("Windows 10") {
        "Windows 10"
    } else {
        "Windows"
    };
    let ver_display = if ver != "N/A" {
        format!("{base_os} ({ver})")
    } else {
        base_os.to_string()
    };
    let arch = if cfg!(target_pointer_width = "64") {
        "64-bit"
    } else {
        "32-bit"
    }
    .to_string();

    let (win_lic, win_key, office_cim_entries) = query_cim_licensing();
    let os_licensed = win_lic.eq_ignore_ascii_case("Licensed");
    let (office_summary, office_warn) = summarize_office(&office_cim_entries);
    let remote_summary = detect_remote_ids();

    OsOfficeLicenseCache {
        os_product: product,
        os_version: ver_display,
        os_arch: arch,
        os_build: build,
        os_license: win_lic,
        os_key: win_key,
        os_licensed,
        office_summary,
        office_warn,
        remote_summary,
    }
}

fn query_cim_licensing() -> (String, String, Vec<(String, String, String)>) {
    let script = r#"
$winSt = "Unknown"; $winKey = "N/A"; $offs = @()
try {
  $prods = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL" -EA Stop |
    Select-Object Name, ApplicationId, PartialProductKey, LicenseStatus
  foreach ($p in $prods) {
    $st = switch ([int]$p.LicenseStatus) { 1 { "Licensed" } 2 { "OOBGrace" } 5 { "Notification" } default { "Unlicensed" } }
    if ($p.ApplicationId -eq '55c92734-d682-4d71-983e-d6ec3f16059f') {
      if ($winSt -ne "Licensed" -or $st -eq "Licensed") { $winSt = $st; $winKey = [string]$p.PartialProductKey }
    } else {
      $offs += [PSCustomObject]@{ name = [string]$p.Name; status = $st; key = [string]$p.PartialProductKey }
    }
  }
} catch {}
[PSCustomObject]@{ wst = $winSt; wkey = $winKey; offs = $offs } | ConvertTo-Json -Compress -Depth 3
"#;

    let mut win_st = "Unknown".to_string();
    let mut win_key = "N/A".to_string();
    let mut offs = Vec::new();
    if let Some(raw) = run_command_timeout(
        "powershell",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        Duration::from_secs(4),
    ) {
        if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
            if let Some(s) = v.get("wst").and_then(Value::as_str) {
                win_st = s.to_string();
            }
            if let Some(k) = v.get("wkey").and_then(Value::as_str) {
                if !k.trim().is_empty() {
                    win_key = k.trim().to_string();
                }
            }
            if let Some(arr) = v.get("offs").and_then(Value::as_array) {
                for item in arr {
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let status = item
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let key = item
                        .get("key")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if !name.is_empty() {
                        offs.push((name, status, key));
                    }
                }
            }
        }
    }
    (win_st, win_key, offs)
}

fn friendly_office_name(raw: &str) -> String {
    let s = raw.rsplit(',').next().unwrap_or(raw).trim();
    let lower = s.to_ascii_lowercase();
    if lower.contains("365") || lower.contains("o365") || lower.contains("mondo") {
        "Microsoft 365 Apps".to_string()
    } else if lower.contains("proplus") {
        "Microsoft Office ProPlus".to_string()
    } else if lower.contains("standard") {
        "Microsoft Office Standard".to_string()
    } else if lower.contains("homebusiness") {
        "Microsoft Office Home & Business".to_string()
    } else if lower.contains("homestudent") {
        "Microsoft Office Home & Student".to_string()
    } else if lower.contains("visio") {
        "Microsoft Visio".to_string()
    } else if lower.contains("project") {
        "Microsoft Project".to_string()
    } else {
        clean_text(s, 48)
    }
}

fn summarize_office(cim_entries: &[(String, String, String)]) -> (String, bool) {
    let mut parts = Vec::new();
    let mut warn = false;
    let mut seen = HashSet::new();

    for (raw_name, status, key) in cim_entries {
        let name = friendly_office_name(raw_name);
        let dedup = format!("{name}:{key}");
        if !seen.insert(dedup) {
            continue;
        }
        let licensed = status.eq_ignore_ascii_case("Licensed");
        if !licensed {
            warn = true;
        }
        if key.is_empty() {
            parts.push(format!("{name} ({status})"));
        } else {
            parts.push(format!("{name} ({status}, Key: {key})"));
        }
    }

    if parts.is_empty() {
        if let Some(c2r) = reg_read_string(
            hklm_root(),
            r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration",
            "ProductReleaseIds",
        ) {
            for pid in c2r
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(3)
            {
                let name = friendly_office_name(pid);
                if seen.insert(name.clone()) {
                    parts.push(format!("{name} (Installed)"));
                }
            }
        }
    }

    // Detect LibreOffice / WPS Office cleanly via Registry uninstall keys
    for root_key in [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ] {
        for sub in reg_enum_subkeys(hklm_root(), root_key, 256) {
            let full = format!("{root_key}\\{sub}");
            if let Some(disp) = reg_read_string(hklm_root(), &full, "DisplayName") {
                let dl = disp.to_ascii_lowercase();
                if (dl.contains("libreoffice") || dl.contains("wps office"))
                    && seen.insert(disp.clone())
                {
                    let ver =
                        reg_read_string(hklm_root(), &full, "DisplayVersion").unwrap_or_default();
                    if ver.is_empty() || disp.contains(&ver) {
                        parts.push(disp);
                    } else {
                        parts.push(format!("{disp} {ver}"));
                    }
                }
            }
        }
    }

    if parts.is_empty() {
        ("Not Installed".to_string(), false)
    } else {
        (
            clean_text(&format!("Product: {}", parts.join(" + ")), 360),
            warn,
        )
    }
}

pub fn detect_remote_ids() -> String {
    let anydesk = find_anydesk_id().unwrap_or_else(|| "Not Installed".into());
    let rustdesk = find_rustdesk_id().unwrap_or_else(|| "Not Installed".into());
    let anyviewer = find_anyviewer_id().unwrap_or_else(|| "Not Installed".into());
    clean_text(
        &format!("AnyDesk: {anydesk} | RustDesk: {rustdesk} | AnyViewer: {anyviewer}"),
        240,
    )
}

fn find_anydesk_id() -> Option<String> {
    let mut paths = vec![
        PathBuf::from(r"C:\ProgramData\AnyDesk\system.conf"),
        PathBuf::from(r"C:\ProgramData\AnyDesk\service.conf"),
    ];
    if let Ok(entries) = fs::read_dir(r"C:\Users") {
        for e in entries.flatten().take(16) {
            paths.push(e.path().join(r"AppData\Roaming\AnyDesk\system.conf"));
        }
    }
    for p in paths {
        if let Ok(text) = fs::read_to_string(&p) {
            for line in text.lines() {
                if let Some(id) = line.strip_prefix("ad.anynet.id=") {
                    let t = id.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
            }
        }
    }
    for bin in [
        r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe",
        r"C:\Program Files\AnyDesk\AnyDesk.exe",
    ] {
        if Path::new(bin).is_file() {
            if let Some(out) = run_command_timeout(bin, &["--get-id"], Duration::from_secs(2)) {
                let t = out.trim();
                if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
                    return Some(t.to_string());
                }
            }
            return Some("Installed".into());
        }
    }
    None
}

fn find_rustdesk_id() -> Option<String> {
    let mut paths = vec![
        PathBuf::from(
            r"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml",
        ),
        PathBuf::from(
            r"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml",
        ),
    ];
    if let Ok(entries) = fs::read_dir(r"C:\Users") {
        for e in entries.flatten().take(16) {
            paths.push(
                e.path()
                    .join(r"AppData\Roaming\RustDesk\config\RustDesk.toml"),
            );
            paths.push(
                e.path()
                    .join(r"AppData\Roaming\RustDesk\config\RustDesk2.toml"),
            );
        }
    }
    for p in paths {
        if let Ok(text) = fs::read_to_string(&p) {
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == "id" {
                        let id = v.trim().trim_matches('\'').trim_matches('"');
                        if !id.is_empty() {
                            return Some(id.to_string());
                        }
                    }
                }
            }
        }
    }
    for bin in [
        r"C:\Program Files\RustDesk\rustdesk.exe",
        r"C:\Program Files (x86)\RustDesk\rustdesk.exe",
    ] {
        if Path::new(bin).is_file() {
            if let Some(out) = run_command_timeout(bin, &["--get-id"], Duration::from_secs(2)) {
                if let Some(last) = out.lines().last() {
                    let t = last.trim();
                    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
                        return Some(t.to_string());
                    }
                }
            }
            return Some("Installed".into());
        }
    }
    None
}

fn find_anyviewer_id() -> Option<String> {
    for sub in [r"SOFTWARE\AnyViewer", r"SOFTWARE\WOW6432Node\AnyViewer"] {
        for field in ["DeviceId", "ClientId", "Id"] {
            if let Some(v) = reg_read_string(hklm_root(), sub, field) {
                return Some(v);
            }
        }
    }
    if Path::new(r"C:\Program Files (x86)\AnyViewer\AnyViewer.exe").is_file()
        || Path::new(r"C:\Program Files\AnyViewer\AnyViewer.exe").is_file()
    {
        return Some("Installed".into());
    }
    None
}

pub fn detect_default_gateway() -> Option<String> {
    let out = run_command_timeout("route", &["print", "0.0.0.0"], Duration::from_secs(2))?;
    for line in out.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() >= 4 && toks[0] == "0.0.0.0" && toks[1] == "0.0.0.0" {
            if let Ok(ip) = toks[2].parse::<Ipv4Addr>() {
                if !ip.is_unspecified() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

pub fn build_ping_targets(gateway: &str) -> Vec<PingTarget> {
    let mut targets = Vec::new();
    let gw = gateway.trim();
    if !gw.is_empty() {
        targets.push(PingTarget {
            service_name: "Ping_Gateway".into(),
            ip: gw.to_string(),
            label: "Gateway".into(),
            warn_ms: 150.0,
            crit_ms: 300.0,
        });
    }
    let configured =
        env::var("PING_TARGETS").unwrap_or_else(|_| "192.168.122.10,8.8.8.8".to_string());
    for raw in configured
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(3)
    {
        if raw.eq_ignore_ascii_case("none") || raw.eq_ignore_ascii_case("off") {
            return Vec::new();
        }
        if raw == gw {
            continue;
        }
        targets.push(PingTarget {
            service_name: format!("Ping_{raw}"),
            ip: raw.to_string(),
            label: raw.to_string(),
            warn_ms: 250.0,
            crit_ms: 500.0,
        });
    }
    targets
}

pub fn load_or_probe_ping() -> PingCacheSnapshot {
    if let Some(raw) = read_fresh_cache("win_ping_v1.dat", 55) {
        if let Ok(parsed) = serde_json::from_str::<PingCacheSnapshot>(&raw) {
            record_ping_history(&parsed.latest);
            return parsed;
        }
    }
    let fresh = probe_ping_now();
    if let Ok(raw) = serde_json::to_string(&fresh) {
        write_cache("win_ping_v1.dat", &raw);
    }
    fresh
}

pub fn probe_ping_now() -> PingCacheSnapshot {
    let gw = detect_default_gateway().unwrap_or_default();
    let targets = build_ping_targets(&gw);
    let now = now_unix_secs();
    let mut handles = Vec::with_capacity(targets.len());
    for t in targets {
        handles.push(thread::spawn(move || {
            let sample = execute_win_ping(&t.ip, 2, now);
            (t.ip, sample)
        }));
    }
    let latest: Vec<(String, PingSample)> =
        handles.into_iter().filter_map(|h| h.join().ok()).collect();
    record_ping_history(&latest);
    PingCacheSnapshot {
        ts: now,
        gateway: gw,
        latest,
    }
}

fn record_ping_history(samples: &[(String, PingSample)]) {
    if samples.is_empty() {
        return;
    }
    let cutoff = now_unix_secs() - 86_400;
    if let Ok(mut guard) = ping_history_map().lock() {
        for (ip, s) in samples {
            let q = guard.entry(ip.clone()).or_default();
            if q.back().is_none_or(|last| last.ts != s.ts) {
                q.push_back(s.clone());
            }
            while q.front().is_some_and(|old| old.ts < cutoff) || q.len() > 1440 {
                q.pop_front();
            }
        }
        let compact: HashMap<String, Vec<PingSample>> = guard
            .iter()
            .map(|(k, v)| {
                let tail: Vec<PingSample> = v.iter().rev().take(120).cloned().collect();
                (k.clone(), tail.into_iter().rev().collect())
            })
            .collect();
        if let Ok(raw) = serde_json::to_string(&compact) {
            write_cache("win_ping_history_v1.dat", &raw);
        }
    }
}

fn execute_win_ping(ip: &str, count: u32, ts: i64) -> PingSample {
    let count_s = count.to_string();
    let out = run_command_timeout(
        "ping",
        &["-n", &count_s, "-w", "800", ip],
        Duration::from_secs(3),
    )
    .unwrap_or_default();
    parse_windows_ping_output(&out, count, ts)
}

pub fn parse_windows_ping_output(text: &str, default_tx: u32, ts: i64) -> PingSample {
    let mut tx = default_tx.max(1);
    let mut rx = 0u32;
    let mut rtts = Vec::new();
    let mut min_ms = 0.0;
    let mut max_ms = 0.0;
    let mut avg_ms = 0.0;
    let mut parsed_summary = false;

    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("ttl=") {
            if lower.contains("time<1ms") || lower.contains("waktu<1ms") {
                rtts.push(0.5);
            } else {
                for key in ["time=", "waktu="] {
                    if let Some(pos) = lower.find(key) {
                        if let Some(v) = parse_first_float(&trimmed[pos + key.len()..]) {
                            rtts.push(v);
                            break;
                        }
                    }
                }
            }
        }
        if (lower.contains("sent =") && lower.contains("received ="))
            || (lower.contains("dikirim =") && lower.contains("diterima ="))
        {
            let nums = extract_ints(trimmed);
            if nums.len() >= 2 {
                tx = nums[0].max(1);
                rx = nums[1].min(tx);
            }
        }
        if lower.contains("minimum =")
            || lower.contains("average =")
            || lower.contains("rata-rata =")
        {
            let nums = extract_ints(trimmed);
            if nums.len() >= 3 {
                min_ms = nums[0] as f64;
                max_ms = nums[1] as f64;
                avg_ms = nums[2] as f64;
                parsed_summary = true;
            }
        }
    }
    if rx == 0 && !rtts.is_empty() {
        rx = (rtts.len() as u32).min(tx);
    }
    if !parsed_summary && !rtts.is_empty() {
        min_ms = rtts.iter().copied().fold(f64::INFINITY, f64::min);
        max_ms = rtts.iter().copied().fold(0.0_f64, f64::max);
        avg_ms = rtts.iter().sum::<f64>() / (rtts.len() as f64);
    }
    PingSample {
        ts,
        tx,
        rx,
        min_ms: (min_ms * 100.0).round() / 100.0,
        avg_ms: (avg_ms * 100.0).round() / 100.0,
        max_ms: (max_ms * 100.0).round() / 100.0,
    }
}

fn extract_ints(line: &str) -> Vec<u32> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in line.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            if let Ok(v) = cur.parse::<u32>() {
                out.push(v);
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        if let Ok(v) = cur.parse::<u32>() {
            out.push(v);
        }
    }
    out
}

fn parse_first_float(s: &str) -> Option<f64> {
    let mut buf = String::new();
    for ch in s.trim_start().chars() {
        if ch.is_ascii_digit() || (ch == '.' && !buf.contains('.')) {
            buf.push(ch);
        } else if !buf.is_empty() {
            break;
        }
    }
    buf.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

pub fn build_system_and_net_metrics(
    os_info: &OsOfficeLicenseCache,
    dyn_sensors: &DynamicSensorCache,
    ping_snap: &PingCacheSnapshot,
    mode: &str,
    interval_secs: u64,
) -> Vec<Metric> {
    let mut out = Vec::new();

    // 1. Agent_Status
    out.push(Metric {
        id: "Agent_Status".into(),
        unit: Unit::Seconds,
        value: Some(interval_secs as f64),
        limits: None,
        summary: Some(clean_text(
            &format!(
                "OK | Version: {} | Transport: {} | Interval: {}s | OS: Windows",
                env!("CARGO_PKG_VERSION"),
                mode,
                interval_secs
            ),
            200,
        )),
        perfdata: Some(format!("interval_s={interval_secs}")),
        state_override: Some("OK".into()),
    });

    // 2. Info_OS & Windows_License
    let os_state = if os_info.os_licensed { "OK" } else { "WARN" };
    out.push(Metric {
        id: "Info_OS".into(),
        unit: Unit::Seconds,
        value: None,
        limits: None,
        summary: Some(clean_text(
            &format!(
                "{} | OS: {} | Version: {} | Arch: {} | Build: {} | License: {} | Key: {}",
                os_state,
                os_info.os_product,
                os_info.os_version,
                os_info.os_arch,
                os_info.os_build,
                os_info.os_license,
                os_info.os_key
            ),
            360,
        )),
        perfdata: None,
        state_override: Some(os_state.to_string()),
    });
    out.push(Metric {
        id: "Windows_License".into(),
        unit: Unit::Seconds,
        value: None,
        limits: None,
        summary: Some(clean_text(
            &format!(
                "Software is {} (Key: {})",
                os_info.os_license, os_info.os_key
            ),
            160,
        )),
        perfdata: None,
        state_override: Some(os_state.to_string()),
    });

    // 3. Info_Office & Remote_Access_ID
    let off_state = if os_info.office_warn { "WARN" } else { "OK" };
    out.push(Metric {
        id: "Info_Office".into(),
        unit: Unit::Seconds,
        value: None,
        limits: None,
        summary: Some(os_info.office_summary.clone()),
        perfdata: None,
        state_override: Some(off_state.to_string()),
    });
    out.push(Metric {
        id: "Remote_Access_ID".into(),
        unit: Unit::Seconds,
        value: None,
        limits: None,
        summary: Some(os_info.remote_summary.clone()),
        perfdata: None,
        state_override: Some("OK".into()),
    });

    // 4. Info_Network_<NIC> (active physical Up NICs, capped at 3)
    let now_inst = Instant::now();
    if let Ok(mut prev) = nic_prev_map().lock() {
        for nic in dyn_sensors.nics.iter().take(3) {
            let (rx_rate, tx_rate) = if let Some(p) = prev.get(&nic.name) {
                let dt = now_inst.duration_since(p.at).as_secs_f64();
                if dt > 0.5 {
                    (
                        nic.rx.saturating_sub(p.rx) as f64 / dt,
                        nic.tx.saturating_sub(p.tx) as f64 / dt,
                    )
                } else {
                    (0.0, 0.0)
                }
            } else {
                (0.0, 0.0)
            };
            prev.insert(
                nic.name.clone(),
                PrevNic {
                    rx: nic.rx,
                    tx: nic.tx,
                    at: now_inst,
                },
            );
            out.push(Metric {
                id: format!("Info_Network_{}", nic.name),
                unit: Unit::Ms,
                value: None,
                limits: None,
                summary: Some(clean_text(
                    &format!(
                        "OK | IP: {} | Download: {} | Upload: {} | RX Rate: {} | TX Rate: {}",
                        nic.ip,
                        super::format_bytes_human(nic.rx),
                        super::format_bytes_human(nic.tx),
                        super::format_rate_human(rx_rate),
                        super::format_rate_human(tx_rate),
                    ),
                    300,
                )),
                perfdata: Some(format!(
                    "rx_bytes={}c|tx_bytes={}c|rx_bps={rx_rate:.0}|tx_bps={tx_rate:.0}",
                    nic.rx, nic.tx
                )),
                state_override: Some("OK".into()),
            });
        }
    }

    // 5. Ping_<Target>
    let targets = build_ping_targets(&ping_snap.gateway);
    let hist_guard = ping_history_map().lock().ok();
    for t in targets {
        let latest = ping_snap
            .latest
            .iter()
            .find(|(ip, _)| ip == &t.ip)
            .map(|(_, s)| s);
        let Some(s) = latest else { continue };
        let loss_1m = if s.tx > 0 {
            ((s.tx.saturating_sub(s.rx)) as f64 / s.tx as f64) * 100.0
        } else {
            100.0
        };
        let (tx_tot, rx_tot) = hist_guard
            .as_ref()
            .and_then(|g| g.get(&t.ip))
            .map(|q| {
                q.iter().fold((0u64, 0u64), |acc, x| {
                    (acc.0 + x.tx as u64, acc.1 + x.rx as u64)
                })
            })
            .unwrap_or((s.tx as u64, s.rx as u64));
        let loss_24h = if tx_tot > 0 {
            ((tx_tot.saturating_sub(rx_tot)) as f64 / tx_tot as f64) * 100.0
        } else {
            loss_1m
        };
        let state = if s.rx == 0 || loss_1m >= 50.0 || s.avg_ms >= t.crit_ms {
            "CRIT"
        } else if loss_1m > 0.0 || s.avg_ms >= t.warn_ms {
            "WARN"
        } else {
            "OK"
        };
        out.push(Metric {
            id: t.service_name,
            unit: Unit::Ms,
            value: (s.rx > 0).then_some(s.avg_ms),
            limits: Some(Limits {
                warn: t.warn_ms,
                crit: t.crit_ms,
            }),
            summary: Some(clean_text(
                &format!(
                    "Status: {state} | Target: {} ({}) | Loss 1m: {loss_1m:.0}% ({}/{}) | Loss 24h: {loss_24h:.1}% ({rx_tot}/{tx_tot}) | Avg: {:.1} ms | Min/Max: {:.1}/{:.1} ms",
                    t.ip, t.label, s.rx, s.tx, s.avg_ms, s.min_ms, s.max_ms
                ),
                360,
            )),
            perfdata: Some(format!(
                "rta={:.2}ms;{:.0};{:.0}|pl={loss_1m:.0}%|min={:.2}ms|max={:.2}ms",
                s.avg_ms, t.warn_ms, t.crit_ms, s.min_ms, s.max_ms
            )),
            state_override: Some(state.to_string()),
        });
    }

    out
}

pub fn build_inventory_json(
    cpu_static: &CpuStaticInfo,
    static_hw: &StaticHwCache,
    dyn_sensors: &DynamicSensorCache,
    os_info: &OsOfficeLicenseCache,
    mem_total_mb: u64,
) -> Value {
    let phys = if static_hw.physical_cores > 0 {
        static_hw.physical_cores
    } else {
        cpu_static.logical_cores
    };
    let disks: Vec<String> = static_hw
        .disks
        .iter()
        .take(6)
        .map(|d| {
            format!(
                "{} ({}, {}%, {}C)",
                d.model, d.capacity, d.health_pct, d.temp_c
            )
        })
        .collect();
    let nics: Vec<String> = dyn_sensors
        .nics
        .iter()
        .take(4)
        .map(|n| format!("{}: {}", n.name, n.ip))
        .collect();
    let ram_label = if static_hw.ram_total_slots > 0 {
        format!(
            "{}/{} Slot {} {} {}",
            static_hw.ram_used_slots,
            static_hw.ram_total_slots,
            static_hw.ram_ddr,
            static_hw.ram_brands,
            static_hw.ram_sizes
        )
    } else {
        format!("{:.1} GiB", mem_total_mb as f64 / 1024.0)
    };
    json!({
        "hardware": {
            "arch": env::consts::ARCH,
            "cpu": cpu_static.model,
            "cpu_cores": format!("{phys} cores / {} threads", cpu_static.logical_cores),
            "memory_total_mb": mem_total_mb,
            "ram": ram_label,
            "disks": disks,
            "network": nics
        },
        "software": {
            "os": os_info.os_product,
            "version": os_info.os_version,
            "build": os_info.os_build,
            "license": os_info.os_license,
            "office": os_info.office_summary,
            "remote_access": os_info.remote_summary,
            "agent_version": env!("CARGO_PKG_VERSION"),
            "protocol": 2
        }
    })
}

pub fn build_full_inventory_json(
    cpu_static: &CpuStaticInfo,
    static_hw: &StaticHwCache,
    dyn_sensors: &DynamicSensorCache,
    os_info: &OsOfficeLicenseCache,
    mem_total_mb: u64,
    packages: Vec<Value>,
) -> Value {
    let phys = if static_hw.physical_cores > 0 {
        static_hw.physical_cores
    } else {
        cpu_static.logical_cores
    };
    let storage_devices: Vec<Value> = static_hw
        .disks
        .iter()
        .map(|d| {
            json!({
                "model": d.model,
                "media_type": d.dtype,
                "capacity": d.capacity,
                "health_pct": d.health_pct,
                "smart_status": d.smart_status,
                "temp_c": d.temp_c,
                "poh": d.poh,
                "read_tb": d.read_tb,
                "written_tb": d.written_tb,
            })
        })
        .collect();
    let ram_label = if static_hw.ram_total_slots > 0 {
        format!(
            "{}/{} Slot {} | {} | {} MHz | {}",
            static_hw.ram_used_slots,
            static_hw.ram_total_slots,
            static_hw.ram_ddr,
            static_hw.ram_brands,
            static_hw.ram_speed,
            static_hw.ram_sizes
        )
    } else {
        format!("{:.1} GiB", mem_total_mb as f64 / 1024.0)
    };
    json!({
        "hardware": {
            "arch": env::consts::ARCH,
            "cpu": cpu_static.model,
            "cpu_cores": format!("{phys} cores / {} threads", cpu_static.logical_cores),
            "memory_total_mb": mem_total_mb,
            "ram": ram_label,
            "processor": {
                "model": cpu_static.model,
                "max_mhz": cpu_static.mhz,
                "cores": phys,
                "threads": cpu_static.logical_cores,
                "architecture": env::consts::ARCH,
            },
            "memory": {
                "total_mb": mem_total_mb,
                "used_slots": static_hw.ram_used_slots,
                "total_slots": static_hw.ram_total_slots,
                "ddr": static_hw.ram_ddr,
                "brands": static_hw.ram_brands,
                "speed_mhz": static_hw.ram_speed,
                "modules": static_hw.ram_modules,
            },
            "system": {
                "manufacturer": static_hw.sys_manufacturer,
                "model": static_hw.sys_model,
                "serial": static_hw.sys_serial,
            },
            "bios": {
                "vendor": static_hw.bios_vendor,
                "version": static_hw.bios_version,
                "serial": static_hw.sys_serial,
            },
            "gpu": static_hw.gpu_list,
            "storage_devices": storage_devices,
            "network_adapters": dyn_sensors.nics,
            "battery": {
                "present": static_hw.battery_present,
                "name": static_hw.battery_name,
                "design_wh": static_hw.battery_design_wh,
                "full_wh": static_hw.battery_full_wh,
                "cycle_count": static_hw.battery_cycle_count,
            }
        },
        "software": {
            "os": os_info.os_product,
            "version": os_info.os_version,
            "build": os_info.os_build,
            "arch": os_info.os_arch,
            "license": os_info.os_license,
            "office": os_info.office_summary,
            "remote_access": os_info.remote_summary,
            "agent_version": env!("CARGO_PKG_VERSION"),
            "protocol": 2,
            "packages": packages,
        }
    })
}
