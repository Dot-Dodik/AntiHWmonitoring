//! A deployment profile deliberately contains no credentials or executable paths.
use crate::valid_id;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub version: u8,
    pub site: String,
    pub host: String,
    pub mode: String,
    pub interval: u64,
    pub plugins: Vec<String>,
    pub revision: i64,
}
impl Profile {
    pub fn valid(&self) -> bool {
        let mut seen = HashSet::new();
        self.version == 1
            && self.revision > 0
            && valid_id(&self.site)
            && valid_id(&self.host)
            && matches!(self.mode.as_str(), "pull" | "push" | "hybrid")
            && (5..=120).contains(&self.interval)
            && self.plugins.len() <= 12
            && self.plugins.iter().all(|n| {
                !n.is_empty()
                    && n.len() <= 32
                    && n.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                    })
                    && seen.insert(n)
            })
    }
}
#[test]
fn profile_names_and_options() {
    let mut p = Profile {
        version: 1,
        site: "lab".into(),
        host: "win".into(),
        mode: "hybrid".into(),
        interval: 30,
        plugins: vec!["queue".into()],
        revision: 1,
    };
    assert!(p.valid());
    p.plugins.push("queue".into());
    assert!(!p.valid());
    p.plugins = vec!["../bad".into()];
    assert!(!p.valid());
    p.plugins.clear();
    p.interval = 0;
    assert!(!p.valid());
}
