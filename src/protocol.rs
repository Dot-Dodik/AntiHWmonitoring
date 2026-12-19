//! Shared wire format. No OS, network or database dependencies.
use crate::{valid_id, valid_service_id, Report};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WireReport {
    V2(Snapshot),
    V1(Report),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub version: u8,
    pub site: String,
    pub host: String,
    pub complete: bool,
    pub metrics: Vec<Metric>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Percent,
    Celsius,
    Dbm,
    Ms,
    Seconds,
    Rpm,
}
impl Unit {
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Percent => "%",
            Self::Celsius => "°C",
            Self::Dbm => "dBm",
            Self::Ms => "ms",
            Self::Seconds => "s",
            Self::Rpm => "rpm",
        }
    }
    pub fn accepts(self, v: f64) -> bool {
        v.is_finite()
            && match self {
                Self::Percent => (0.0..=100.).contains(&v),
                Self::Celsius => (-273.15..=10000.).contains(&v),
                Self::Dbm => (-200.0..=100.).contains(&v),
                Self::Ms | Self::Seconds => (0.0..=1e15).contains(&v),
                Self::Rpm => (0.0..=100_000.).contains(&v),
            }
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metric {
    pub id: String,
    pub unit: Unit,
    pub value: Option<f64>,
    pub limits: Option<Limits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perfdata: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_override: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub warn: f64,
    pub crit: f64,
}
impl Metric {
    pub fn usage(id: &str, value: f64) -> Self {
        Self {
            id: id.into(),
            unit: Unit::Percent,
            value: Some(value),
            limits: Some(Limits {
                warn: 80.,
                crit: 95.,
            }),
            summary: None,
            perfdata: None,
            state_override: None,
        }
    }
    pub fn state(&self) -> &'static str {
        if let Some(s) = self.state_override.as_deref() {
            return match s {
                "OK" => "OK",
                "WARN" => "WARN",
                "CRIT" => "CRIT",
                _ => "UNKNOWN",
            };
        }
        let Some(v) = self.value else {
            return "UNKNOWN";
        };
        let Some(l) = &self.limits else { return "OK" };
        if l.warn < l.crit {
            crate::severity(v, l.warn, l.crit)
        } else {
            crate::severity(-v, -l.warn, -l.crit)
        }
    }
    fn valid(&self) -> bool {
        valid_service_id(&self.id)
            && (!matches!(self.id.as_str(), "CPU" | "Memory" | "Filesystem /")
                || self.unit == Unit::Percent)
            && self.value.is_none_or(|v| self.unit.accepts(v))
            && self.limits.as_ref().is_none_or(|l| {
                l.warn != l.crit && self.unit.accepts(l.warn) && self.unit.accepts(l.crit)
            })
            && self
                .summary
                .as_deref()
                .is_none_or(|s| s.len() <= 2048 && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
            && self
                .perfdata
                .as_deref()
                .is_none_or(|p| p.len() <= 4096 && !p.bytes().any(|b| b < 0x20 || b == 0x7f))
            && self
                .state_override
                .as_deref()
                .is_none_or(|s| matches!(s, "OK" | "WARN" | "CRIT" | "UNKNOWN"))
    }
}
impl Snapshot {
    pub fn valid(&self) -> bool {
        let mut ids = HashSet::new();
        self.version == 2
            && valid_id(&self.site)
            && valid_id(&self.host)
            && (1..=512).contains(&self.metrics.len())
            && self.metrics.iter().all(|m| m.valid() && ids.insert(&m.id))
            && self.inventory.as_ref().is_none_or(|v| {
                v.is_object() && serde_json::to_string(v).is_ok_and(|s| s.len() <= 8192)
            })
    }
}
impl WireReport {
    pub fn normalize(self) -> Option<Snapshot> {
        match self {
            Self::V2(s) => s.valid().then_some(s),
            Self::V1(r) if r.valid() => Some(r.into()),
            _ => None,
        }
    }
}
impl From<Report> for Snapshot {
    fn from(r: Report) -> Self {
        let mut metrics = vec![
            Metric::usage("CPU", r.cpu),
            Metric::usage("Memory", r.memory),
            Metric::usage("Filesystem /", r.disk),
        ];
        let complete = r.services.is_some();
        for (id, value) in r.services.unwrap_or_default() {
            metrics.push(Metric::usage(&id, value));
        }
        Self {
            version: 2,
            site: r.site,
            host: r.host,
            complete,
            metrics,
            inventory: None,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Snapshot {
        Snapshot {
            version: 2,
            site: "lab".into(),
            host: "phone".into(),
            complete: true,
            metrics: vec![Metric::usage("Memory", 30.)],
            inventory: None,
        }
    }
    #[test]
    fn lower_is_worse_and_unavailable() {
        let mut m = Metric::usage("battery", 98.);
        m.limits = Some(Limits {
            warn: 25.,
            crit: 10.,
        });
        for (value, state) in [
            (Some(98.), "OK"),
            (Some(25.), "WARN"),
            (Some(10.), "CRIT"),
            (None, "UNKNOWN"),
        ] {
            m.value = value;
            assert_eq!(m.state(), state);
        }
    }
    #[test]
    fn reject_bad_ranges_duplicates_and_versions() {
        let mut s = sample();
        assert!(s.valid());
        s.version = 3;
        assert!(!s.valid());
        s.version = 2;
        s.metrics.push(Metric::usage("Memory", 10.));
        assert!(!s.valid());
        s.metrics.pop();
        s.metrics[0].value = Some(f64::NAN);
        assert!(!s.valid());
        s.metrics[0].value = Some(0.);
        s.metrics[0].limits = Some(Limits { warn: 2., crit: 2. });
        assert!(!s.valid());
    }
    #[test]
    fn snapshot_inventory_validation() {
        let mut s = sample();
        s.inventory = Some(serde_json::json!({
            "hardware": { "arch": "x86_64" },
            "software": { "os": "linux", "agent_version": "3.0.0" }
        }));
        assert!(s.valid());
        s.inventory = Some(serde_json::json!(["not-an-object"]));
        assert!(!s.valid());
        s.inventory = Some(serde_json::json!({ "blob": "x".repeat(9000) }));
        assert!(!s.valid());
    }
    #[test]
    fn legacy_inventory_and_version_isolation() {
        let v = r#"{"site":"a","host":"b","cpu":0,"memory":0,"disk":0}"#;
        let s = serde_json::from_str::<WireReport>(v)
            .unwrap()
            .normalize()
            .unwrap();
        assert!(!s.complete);
        assert_eq!(s.metrics.len(), 3);
        assert!(serde_json::from_str::<WireReport>(&v.replace("{", r#"{"version":3,"#)).is_err());
    }
    #[test]
    fn perfdata_and_summary_bounds() {
        let mut s = sample();
        s.metrics[0].summary = Some("x".repeat(2048));
        s.metrics[0].perfdata = Some("cpu=42%;80;95".into());
        assert!(s.valid());
        s.metrics[0].perfdata = Some("p".repeat(4097));
        assert!(!s.valid());
        s.metrics[0].perfdata = Some("bad\nline".into());
        assert!(!s.valid());
    }
}
