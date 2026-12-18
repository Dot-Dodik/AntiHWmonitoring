use jni::{
    objects::{JClass, JString},
    sys::{jdouble, jstring},
    JNIEnv,
};
use rustmon::protocol::{Limits, Metric, Snapshot, Unit};

fn snapshot(
    site: String,
    host: String,
    ram: f64,
    storage: f64,
    battery: f64,
    seconds: f64,
    temperature: f64,
) -> Option<String> {
    let s = Snapshot {
        version: 2,
        site,
        host,
        complete: true,
        metrics: vec![
            Metric::usage("Memory", ram),
            Metric::usage("Storage", storage),
            Metric {
                id: "Battery".into(),
                unit: Unit::Percent,
                value: (0.0..=100.).contains(&battery).then_some(battery),
                limits: Some(Limits {
                    warn: 25.,
                    crit: 10.,
                }),
                summary: None,
                perfdata: None,
                state_override: None,
            },
            Metric {
                id: "Uptime".into(),
                unit: Unit::Seconds,
                value: Some(seconds),
                limits: None,
                summary: None,
                perfdata: None,
                state_override: None,
            },
            Metric {
                id: "Battery.temperature".into(),
                unit: Unit::Celsius,
                value: temperature.is_finite().then_some(temperature),
                limits: Some(Limits {
                    warn: 42.,
                    crit: 48.,
                }),
                summary: None,
                perfdata: None,
                state_override: None,
            },
        ],
        inventory: Some(serde_json::json!({
            "hardware": { "arch": "arm64" },
            "software": { "os": "Android", "agent_version": env!("CARGO_PKG_VERSION"), "protocol": 2 }
        })),
    };
    if !s.valid() {
        return None;
    }
    serde_json::to_string(&s).ok()
}
#[no_mangle]
pub extern "system" fn Java_id_hwmonitoring_agent_MainActivity_report(
    mut env: JNIEnv,
    _: JClass,
    site: JString,
    host: JString,
    ram: jdouble,
    storage: jdouble,
    battery: jdouble,
    seconds: jdouble,
    temp: jdouble,
) -> jstring {
    let build = || -> Option<jstring> {
        let site = env.get_string(&site).ok()?.into();
        let host = env.get_string(&host).ok()?.into();
        let json = snapshot(site, host, ram, storage, battery, seconds, temp)?;
        Some(env.new_string(json).ok()?.into_raw())
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(build))
        .ok()
        .flatten()
        .unwrap_or(std::ptr::null_mut())
}
#[test]
fn absent_battery_and_no_synthetic_cpu() {
    let text = snapshot("lab".into(), "phone".into(), 32., 52., -1., 8., f64::NAN).unwrap();
    let s: Snapshot = serde_json::from_str(&text).unwrap();
    assert!(s.valid());
    assert!(s.metrics.iter().all(|m| m.id != "CPU"));
    assert_eq!(s.metrics[2].state(), "UNKNOWN");
    assert_eq!(s.metrics[4].state(), "UNKNOWN");
}
#[test]
fn validate_phone() {
    assert!(snapshot("".into(), "phone".into(), 10., 2., 30., 10., 42.).is_none());
    let s: Snapshot = serde_json::from_str(
        &snapshot("lab".into(), "phone".into(), 10., 2., 10., 10., 44.).unwrap(),
    )
    .unwrap();
    assert_eq!(s.metrics[2].state(), "CRIT");
    assert_eq!(s.metrics[4].state(), "WARN");
}
