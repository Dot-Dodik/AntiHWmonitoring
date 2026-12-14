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
}
