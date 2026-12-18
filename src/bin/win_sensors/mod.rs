//! Shared Win32 Registry, subprocess timeout, non-JSON disk cache, formatting,
//! and Snapshot size-budget helpers for the Windows agent.

pub mod hardware;
pub mod system_net;

use rustmon::{
    protocol::{Metric, Snapshot},
    valid_service_id,
};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SNAPSHOT_BUDGET_BYTES: usize = 15_800;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Returns a persistent cache directory outside `BUFFER_DIR` so offline buffer
/// recovery tests (`*.json` glob in `BUFFER_DIR`) are never polluted.
pub fn cache_dir() -> PathBuf {
    if let Ok(pd) = env::var("ProgramData") {
        let p = PathBuf::from(pd).join("AntiHWmonitoring").join("hwcache");
        if ensure_writable_dir(&p) {
            return p;
        }
    }
    let fallback = env::temp_dir().join("antihwmonitoring_hwcache");
    let _ = fs::create_dir_all(&fallback);
    fallback
}

fn ensure_writable_dir(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(".write_probe.tmp");
    if fs::write(&probe, b"1").is_ok() {
        let _ = fs::remove_file(&probe);
        true
    } else {
        false
    }
}

pub fn read_fresh_cache(name: &str, max_age_secs: i64) -> Option<String> {
    let path = cache_dir().join(name);
    let meta = fs::metadata(&path).ok()?;
    let modified = meta.modified().ok()?;
    let age = SystemTime::now().duration_since(modified).ok()?.as_secs() as i64;
    if age > max_age_secs {
        return None;
    }
    let exe_mtime = env::current_exe()
        .ok()
        .and_then(|p| fs::metadata(p).ok())
        .and_then(|m| m.modified().ok());
    if let Some(exe_t) = exe_mtime {
        if modified < exe_t {
            return None;
        }
    }
    fs::read_to_string(path).ok()
}

pub fn write_cache(name: &str, content: &str) {
    let dir = cache_dir();
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(name);
    let tmp = dir.join(format!("{name}.tmp"));
    if fs::write(&tmp, content).is_ok() {
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        let _ = fs::rename(&tmp, &path);
    }
}

/// Runs a subprocess hidden (`CREATE_NO_WINDOW`) with a strict wall-clock timeout
/// so hung WMI/PowerShell/ping invocations never stall agent pushes.
pub fn run_command_timeout(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let mut child = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stdout_pipe {
            let _ = r.take(512 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe {
            let _ = r.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break true;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                break true;
            }
        }
    };

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    if timed_out && out_bytes.is_empty() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out_bytes).into_owned();
    if !stdout.trim().is_empty() {
        Some(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&err_bytes).into_owned();
        (!stderr.trim().is_empty()).then_some(stderr)
    }
}

struct RegGuard(HKEY);
impl Drop for RegGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle came from a successful RegOpenKeyExW call.
            unsafe { RegCloseKey(self.0) };
        }
    }
}

pub fn reg_read_string(hkey_root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let sub_w = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    // SAFETY: sub_w is NUL-terminated UTF-16 and handle receives the opened key.
    let status = unsafe { RegOpenKeyExW(hkey_root, sub_w.as_ptr(), 0, KEY_READ, &mut handle) };
    if status != ERROR_SUCCESS || handle.is_null() {
        return None;
    }
    let _guard = RegGuard(handle);
    reg_query_string_handle(handle, value_name)
}

pub fn reg_query_string_handle(handle: HKEY, value_name: &str) -> Option<String> {
    let val_w = wide(value_name);
    let mut ty: u32 = 0;
    let mut size: u32 = 0;
    // SAFETY: queries byte size for value_name on an open registry handle.
    let st1 = unsafe {
        RegQueryValueExW(
            handle,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if st1 != ERROR_SUCCESS || size == 0 || size > 65_536 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: buf matches the queried size on the open registry handle.
    let st2 = unsafe {
        RegQueryValueExW(
            handle,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr(),
            &mut size,
        )
    };
    if st2 != ERROR_SUCCESS || !matches!(ty, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    let len = (size as usize).min(buf.len());
    let u16s: Vec<u16> = buf[..len]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    let s = String::from_utf16_lossy(&u16s[..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

pub fn reg_read_u32(hkey_root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let sub_w = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    // SAFETY: sub_w is NUL-terminated UTF-16.
    if unsafe { RegOpenKeyExW(hkey_root, sub_w.as_ptr(), 0, KEY_READ, &mut handle) }
        != ERROR_SUCCESS
        || handle.is_null()
    {
        return None;
    }
    let _guard = RegGuard(handle);
    let val_w = wide(value_name);
    let mut ty: u32 = 0;
    let mut out: u32 = 0;
    let mut size: u32 = 4;
    // SAFETY: out is a 4-byte initialized buffer for REG_DWORD.
    let st = unsafe {
        RegQueryValueExW(
            handle,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            (&mut out as *mut u32).cast::<u8>(),
            &mut size,
        )
    };
    (st == ERROR_SUCCESS && ty == REG_DWORD && size == 4).then_some(out)
}

pub fn reg_enum_subkeys(hkey_root: HKEY, subkey: &str, limit: usize) -> Vec<String> {
    let sub_w = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    // SAFETY: sub_w is NUL-terminated UTF-16.
    if unsafe { RegOpenKeyExW(hkey_root, sub_w.as_ptr(), 0, KEY_READ, &mut handle) }
        != ERROR_SUCCESS
        || handle.is_null()
    {
        return Vec::new();
    }
    let _guard = RegGuard(handle);
    let mut out = Vec::new();
    for idx in 0..limit {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        // SAFETY: name_buf receives up to 256 UTF-16 code units.
        let st = unsafe {
            RegEnumKeyExW(
                handle,
                idx as u32,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if st != ERROR_SUCCESS {
            break;
        }
        let s = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if !s.is_empty() {
            out.push(s);
        }
    }
    out
}

pub fn hklm_root() -> HKEY {
    HKEY_LOCAL_MACHINE
}

pub fn sanitize_service_id(raw: &str, fallback: &str) -> String {
    let mut s: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() && !matches!(c, '<' | '>' | '"' | '\'' | '\\')
            {
                c
            } else {
                '_'
            }
        })
        .collect();
    s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.len() > 100 {
        s.truncate(100);
        s = s.trim_end().to_string();
    }
    if valid_service_id(&s) {
        s
    } else {
        fallback.to_string()
    }
}

pub fn clean_text(raw: &str, max_bytes: usize) -> String {
    let filtered: String = raw
        .chars()
        .map(|c| {
            if (c as u32) < 0x20 || c as u32 == 0x7f {
                ' '
            } else {
                c
            }
        })
        .collect();
    let collapsed = filtered.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() <= max_bytes {
        return collapsed;
    }
    let mut end = max_bytes;
    while end > 0 && !collapsed.is_char_boundary(end) {
        end -= 1;
    }
    collapsed[..end].trim_end().to_string()
}

pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate_human(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes_per_sec.max(0.0);
    if b >= GB {
        format!("{:.2} GB/s", b / GB)
    } else if b >= MB {
        format!("{:.2} MB/s", b / MB)
    } else if b >= KB {
        format!("{:.2} KB/s", b / KB)
    } else {
        format!("{b:.0} B/s")
    }
}

/// Ensures unique service IDs cleanly and guarantees serialized JSON fits inside
/// `/api/ingest` and `buffer.rs` 16 KiB envelope.
pub fn push_unique_metric(metrics: &mut Vec<Metric>, used: &mut HashSet<String>, mut m: Metric) {
    let base = sanitize_service_id(&m.id, "Service");
    let mut candidate = base.clone();
    let mut idx = 2usize;
    while !used.insert(candidate.clone()) {
        let suffix = format!(" #{idx}");
        let max_base = 100usize.saturating_sub(suffix.len());
        let prefix: String = base.chars().take(max_base).collect();
        candidate = format!("{}{suffix}", prefix.trim_end());
        idx += 1;
    }
    m.id = candidate;
    metrics.push(m);
}

pub fn enforce_snapshot_budget(s: &mut Snapshot) {
    if serde_json::to_vec(s).is_ok_and(|b| b.len() <= SNAPSHOT_BUDGET_BYTES) {
        return;
    }
    for m in &mut s.metrics {
        if let Some(ref mut sum) = m.summary {
            if sum.len() > 220 {
                *sum = clean_text(sum, 220);
            }
        }
        if let Some(ref mut perf) = m.perfdata {
            if perf.len() > 96 {
                *perf = clean_text(perf, 96);
            }
        }
    }
    if serde_json::to_vec(s).is_ok_and(|b| b.len() <= SNAPSHOT_BUDGET_BYTES) {
        return;
    }
    s.inventory = None;
    while s.metrics.len() > 8
        && serde_json::to_vec(s).is_ok_and(|b| b.len() > SNAPSHOT_BUDGET_BYTES)
    {
        s.metrics.pop();
    }
}
