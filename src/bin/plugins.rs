use super::{Metric, Result, Snapshot};
use rustmon::bakery::Profile;
use std::{env, fs, io::Read, path::Path, sync::OnceLock, time::Duration};

static PROFILE: OnceLock<Profile> = OnceLock::new();

fn bytes(file: &Path) -> Result<Vec<u8>> {
    if !fs::symlink_metadata(file)?.is_file() {
        return Err("expected regular data file".into());
    }
    let mut data = Vec::new();
    fs::File::open(file)?.take(4097).read_to_end(&mut data)?;
    if data.len() > 4096 {
        return Err("data exceeds 4096 bytes".into());
    }
    Ok(data)
}

// Called only during single-threaded startup, before the runtime or collectors start.
pub fn init() -> Result<()> {
    let Some(file) = env::var_os("AGENT_PROFILE") else {
        return Ok(());
    };
    let p: Profile = serde_json::from_slice(&bytes(Path::new(&file))?)?;
    if !p.valid() {
        return Err("invalid AGENT_PROFILE".into());
    }
    if !p.plugins.is_empty() && env::var_os("PLUGIN_DIR").is_none_or(|p| p.is_empty()) {
        return Err("set PLUGIN_DIR for selected plugins".into());
    }
    for (name, value) in [
        ("SITE", p.site.as_str()),
        ("MONITOR_HOST", &p.host),
        ("AGENT_MODE", &p.mode),
        ("AGENT_PROTOCOL", "2"),
        ("INTERVAL", &p.interval.to_string()),
    ] {
        if env::var_os(name).is_some_and(|v| v != value) {
            return Err(format!("profile conflicts with {name}").into());
        }
        env::set_var(name, value);
    }
    PROFILE.set(p).map_err(|_| "duplicate profile".into())
}
fn read_metric(dir: &Path, name: &str) -> Result<Metric> {
    let path = dir.join(format!("metric-{name}.json"));
    let m: Metric = serde_json::from_slice(&bytes(&path)?)?;
    if m.id != format!("plugin.{name}")
        || fs::symlink_metadata(&path)?.modified()?.elapsed()? > Duration::from_secs(180)
    {
        return Err("unexpected id or expired metric".into());
    }
    Ok(m)
}
pub fn enrich(s: &mut Snapshot) {
    if let (Some(p), Some(dir)) = (PROFILE.get(), env::var_os("PLUGIN_DIR")) {
        append(s, &p.plugins, Path::new(&dir));
    }
}
fn append(s: &mut Snapshot, names: &[String], dir: &Path) {
    for name in names {
        if let Ok(m) = read_metric(dir, name) {
            s.metrics.push(m);
            if s.valid() && serde_json::to_vec(s).is_ok_and(|bytes| bytes.len() <= 16384) {
                continue;
            }
            s.metrics.pop();
        }
        // Keep built-in samples usable. A failed reader cannot signal removal.
        s.complete = false;
        eprintln!("plugin {name}: invalid, missing or expired sample");
    }
}
#[test]
fn isolate_bad_plugin() {
    let path = env::temp_dir().join(format!(
        "hwplugins-{}-{}",
        std::process::id(),
        super::buffer::now().unwrap()
    ));
    fs::create_dir(&path).unwrap();
    let file = path.join("metric-queue.json");
    fs::write(
        &file,
        br#"{"id":"plugin.queue","value":93,"unit":"percent","limits":{"warn":80,"crit":95}}"#,
    )
    .unwrap();
    let mut s = Snapshot {
        version: 2,
        site: "lab".into(),
        host: "web".into(),
        complete: true,
        metrics: vec![Metric::usage("Memory", 20.)],
        inventory: None,
    };
    append(&mut s, &["queue".into(), "absent".into()], &path);
    assert!(s.valid() && !s.complete);
    assert_eq!(s.metrics[1].state(), "WARN");
    fs::remove_file(&file).unwrap();
    fs::remove_dir(path).unwrap();
}
