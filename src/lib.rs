pub mod bakery;
pub mod protocol;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub site: String,
    pub host: String,
    pub cpu: f64,
    pub memory: f64,
    pub disk: f64,
    /// Omitted means the inventory was incomplete, not that services vanished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<std::collections::BTreeMap<String, f64>>,
}
pub fn valid_id(v: &str) -> bool {
    (1..=100).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn valid_service_id(v: &str) -> bool {
    (1..=100).contains(&v.len())
        && !v.starts_with(' ')
        && !v.ends_with(' ')
        && v.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'\'' | b'\\'))
}
impl Report {
    pub fn valid(&self) -> bool {
        valid_id(&self.host)
            && valid_id(&self.site)
            && self.services.as_ref().is_none_or(|m| {
                m.len() <= 64
                    && m.iter().all(|(k, v)| {
                        valid_id(k)
                            && !matches!(k.as_str(), "CPU" | "Memory")
                            && (0.0..=100.).contains(v)
                    })
            })
            && [self.cpu, self.memory, self.disk]
                .iter()
                .all(|x| (0.0..=100.).contains(x))
    }
}
pub fn severity(x: f64, w: f64, c: f64) -> &'static str {
    if x >= c {
        "CRIT"
    } else if x >= w {
        "WARN"
    } else {
        "OK"
    }
}
pub fn secret(key: &str) -> String {
    let s = std::env::var(key).expect(key);
    assert!(
        s.len() >= 24
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
        "invalid {key}"
    );
    s
}
pub fn secret_eq(input: &str, expected: &str) -> bool {
    if input.len() > 512 || expected.is_empty() {
        return false;
    }
    let a = input.as_bytes();
    let b = expected.as_bytes();
    let mut diff = a.len() ^ b.len();
    for (i, &byte) in b.iter().enumerate() {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ byte);
    }
    std::hint::black_box(diff) == 0
}
pub fn log_event(level: &str, component: &str, message: &str) {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let line = serde_json::json!({
        "ts_ms": ts_ms,
        "level": level,
        "component": component,
        "msg": message
    })
    .to_string();
    if level == "INFO" {
        println!("{line}");
    } else {
        eprintln!("{line}");
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: i64,
    pub month: u64,
    pub day: u64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
    /// Monday = 0, Tuesday = 1, ..., Sunday = 6.
    pub weekday_mon0: u8,
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn civil_from_unix(ts: i64, offset_hours: i32) -> LocalTime {
    let clamped_off = i64::from(offset_hours.clamp(-12, 14));
    let local = ts.saturating_add(clamped_off * 3_600);
    let days = local.div_euclid(86_400);
    let secs_of_day = local.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // 1970-01-01 was Thursday (index 3 when Monday = 0).
    let weekday_mon0 = (days + 3).rem_euclid(7) as u8;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    LocalTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        weekday_mon0,
    }
}

pub fn format_ts_hm(ts: i64, offset_hours: i32) -> String {
    let t = civil_from_unix(ts, offset_hours);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        t.year, t.month, t.day, t.hour, t.minute
    )
}

pub fn format_ts_hms(ts: i64, offset_hours: i32) -> String {
    let t = civil_from_unix(ts, offset_hours);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

pub fn format_utc_rfc3339(ts: i64) -> String {
    let t = civil_from_unix(ts, 0);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

pub fn csv_cell(value: &str, sep: char) -> String {
    let clean = value.replace(['\r', '\n'], " ");
    let trimmed = clean.trim_start();
    let formula_risk = trimmed.starts_with(['=', '+', '-', '@']);
    let safe = if formula_risk {
        format!("'{clean}")
    } else {
        clean
    };
    if safe.contains(sep) || safe.contains('"') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thresholds() {
        for (x, state) in [(0., "OK"), (79.99, "OK"), (80., "WARN"), (95., "CRIT")] {
            assert_eq!(severity(x, 80., 95.), state)
        }
    }
    #[test]
    fn validation() {
        assert!(valid_id("jkt-db_01.local"));
        assert!(!valid_id("a\nb"));
        assert!(!valid_id(""));
        assert!(!Report {
            site: "a".into(),
            host: "h".into(),
            cpu: 101.,
            memory: 0.,
            disk: 0.,
            services: None
        }
        .valid())
    }
    #[test]
    fn constant_time_secret_comparison() {
        assert!(secret_eq("abc123def456", "abc123def456"));
        assert!(!secret_eq("abc123def457", "abc123def456"));
        assert!(!secret_eq("abc123def45", "abc123def456"));
        assert!(!secret_eq("abc123def4567", "abc123def456"));
        assert!(!secret_eq("", ""));
        assert!(!secret_eq(&"a".repeat(513), "a"));
    }
    #[test]
    fn civil_calendar_and_csv_safety() {
        let epoch = civil_from_unix(0, 0);
        assert_eq!(
            (epoch.year, epoch.month, epoch.day, epoch.weekday_mon0),
            (1970, 1, 1, 3)
        );
        let leap = civil_from_unix(1_709_164_800, 0);
        assert_eq!(
            (leap.year, leap.month, leap.day, leap.weekday_mon0),
            (2024, 2, 29, 3)
        );
        // 2026-12-15 11:30 WIB (+7) == 2026-12-15 04:30 UTC (1797309000)
        let wib = civil_from_unix(1_797_309_000, 7);
        assert_eq!(
            (wib.year, wib.month, wib.day, wib.hour, wib.minute),
            (2026, 12, 15, 11, 30)
        );
        assert_eq!(wib.weekday_mon0, 1);
        assert_eq!(format_utc_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(csv_cell("=CMD()", ','), "'=CMD()");
        assert_eq!(csv_cell("a,b", ','), "\"a,b\"");
    }
}
