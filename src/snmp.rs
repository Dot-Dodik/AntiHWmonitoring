//! Read sysUpTime only on explicitly configured lab hosts.
use super::*;
use rustmon::protocol::{Metric, Unit};
use std::net::SocketAddrV4;

pub fn allowed(addr: &str) -> bool {
    addr.parse::<SocketAddrV4>()
        .is_ok_and(|v| v.port() != 0 && (v.ip().is_private() || v.ip().is_loopback()))
}

fn uptime(stdout: &[u8]) -> Option<f64> {
    let ticks = std::str::from_utf8(stdout)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    Some(f64::from(ticks) / 100.0)
}

pub async fn snapshot(site: &str, host: &str, addr: &str) -> Option<Snapshot> {
    if !allowed(addr)
        || [site, host]
            .iter()
            .any(|v| !rustmon::valid_id(v) || matches!(*v, "." | ".."))
    {
        return None;
    }
    let root =
        std::env::var_os("SNMP_CONFIG_ROOT").unwrap_or_else(|| "/run/hwmonitoring/snmp".into());
    let folder = std::path::PathBuf::from(root).join(site).join(host);
    if !folder.is_absolute() || !folder.join("snmp.conf").is_file() {
        return None;
    }
    let out = tokio::process::Command::new("snmpget")
        .env_clear()
        .env("PATH", std::env::var_os("PATH")?)
        .env("SNMPCONFPATH", folder)
        .env("MIBS", "")
        .args([
            "-v3",
            "-l",
            "authPriv",
            "-r",
            "0",
            "-t",
            "3",
            "-Oqvt",
            &format!("udp:{addr}"),
            ".1.3.6.1.2.1.1.3.0",
        ])
        .kill_on_drop(true)
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(Snapshot {
        version: 2,
        site: site.into(),
        host: host.into(),
        complete: false,
        metrics: vec![Metric {
            id: "SNMP.Uptime".into(),
            value: Some(uptime(&out.stdout)?),
            unit: Unit::Seconds,
            limits: None,
            summary: None,
            perfdata: None,
            state_override: None,
        }],
        inventory: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lab_targets_and_timeticks() {
        assert!(allowed("127.0.0.1:2161"));
        assert!(allowed("192.168.1.5:161"));
        for bad in [
            "example.invalid:161",
            "192.0.2.1:161",
            "10.0.0.1:0",
            "10.0.0.0/8",
        ] {
            assert!(!allowed(bad));
        }
        assert_eq!(uptime(b"12345\n"), Some(123.45));
        assert_eq!(uptime(b"4294967296"), None);
        assert_eq!(uptime(b"unknown"), None);
    }
}
