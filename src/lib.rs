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
}
