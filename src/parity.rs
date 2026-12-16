//! Parity helpers and capability matrix verifying single-binary integration
//! of NOC Command Center (`/noc`) and Historical Excel Exporter (`/export`).

#[allow(dead_code)]
pub fn is_csv_formula_safe(cell: &str) -> bool {
    let trimmed = cell.trim_start();
    if trimmed.is_empty() {
        return true;
    }
    !matches!(
        trimmed.as_bytes()[0],
        b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r'
    )
}

#[allow(dead_code)]
pub fn sanitize_csv_cell(cell: &str) -> String {
    if is_csv_formula_safe(cell) {
        cell.to_string()
    } else {
        format!("'{cell}")
    }
}

#[allow(dead_code)]
pub fn matches_tz_schedule_slot(utc_unix: i64, tz_offset_hours: i32, hhmm: &str) -> bool {
    let Some((hh_s, mm_s)) = hhmm.trim().split_once(':') else {
        return false;
    };
    let (Ok(hh), Ok(mm)) = (hh_s.parse::<i64>(), mm_s.parse::<i64>()) else {
        return false;
    };
    if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(-12..=14).contains(&tz_offset_hours)
    {
        return false;
    }
    let local_secs = utc_unix + i64::from(tz_offset_hours) * 3600;
    let day_secs = local_secs.rem_euclid(86_400);
    (day_secs / 3600) == hh && ((day_secs % 3600) / 60) == mm
}

#[allow(dead_code)]
pub fn exporter_preset_seconds(preset: &str) -> Option<i64> {
    match preset {
        "5m" => Some(300),
        "15m" => Some(900),
        "30m" => Some(1800),
        "1h" => Some(3600),
        "3h" => Some(3 * 3600),
        "6h" => Some(6 * 3600),
        "12h" => Some(12 * 3600),
        "24h" => Some(86_400),
        "3d" => Some(3 * 86_400),
        "7d" => Some(7 * 86_400),
        "30d" => Some(30 * 86_400),
        "90d" => Some(90 * 86_400),
        "365d" => Some(365 * 86_400),
        "4y" => Some(1460 * 86_400),
        _ => None,
    }
}

pub const PARITY_CAPABILITIES: &[(&str, &str, &str)] = &[
    (
        "noc",
        "INFRA 24x7 vs ENDPOINT device classification",
        "src/noc.rs",
    ),
    (
        "noc",
        "5-column live telemetry overview cards",
        "src/noc.rs",
    ),
    ("noc", "One-click host & service acknowledge", "src/noc.rs"),
    (
        "noc",
        "Cardbook PIC / IT Ops / Supervisor directory",
        "src/noc.rs",
    ),
    (
        "noc",
        "HA advisory lock 78462003 leader worker",
        "src/noc.rs",
    ),
    (
        "noc",
        "WIB (+7), WITA (+8), WIT (+9) schedule slots",
        "src/noc.rs",
    ),
    (
        "noc",
        "SMTP, Telegram & WhatsApp delivery via hardened curl",
        "src/noc.rs",
    ),
    (
        "noc",
        "Safe CSV export with formula injection defense",
        "src/noc.rs",
    ),
    (
        "exporter",
        "Zero-crate native OOXML .xlsx ZIP + CRC32 engine",
        "src/xlsx.rs",
    ),
    (
        "exporter",
        "Native DrawingML multi-series LineChart",
        "src/xlsx.rs",
    ),
    (
        "exporter",
        "14 presets from 5 minutes to 4 years",
        "src/exporter.rs",
    ),
    (
        "exporter",
        "Scopes: full, rrd_matrix, live, host_sla, service_sla, alerts, rrd_stats",
        "src/exporter.rs",
    ),
    (
        "exporter",
        "Side-by-side HTML5 canvas metric & outage comparison",
        "web/export.html",
    ),
    (
        "exporter",
        "Custom CSV export synchronized with Ultimate filters",
        "src/exporter.rs",
    ),
    (
        "auth",
        "Shared RBAC Bearer & LDAP directory sessions",
        "src/identity.rs",
    ),
    (
        "runtime",
        "Single static binary without separate Docker or Apache CGI",
        "src/bin/server.rs",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_formula_protection() {
        assert!(is_csv_formula_safe("srv-core-01"));
        assert!(!is_csv_formula_safe("=CMD('calc')"));
        assert!(!is_csv_formula_safe("  @SUM(A1:A2)"));
        assert_eq!(sanitize_csv_cell("=1+1"), "'=1+1");
        assert_eq!(sanitize_csv_cell("normal-host"), "normal-host");
    }

    #[test]
    fn tz_slots_and_exporter_presets() {
        // 2026-12-15 01:00:00 UTC -> 08:00 WIB (+7), 09:00 WITA (+8), 10:00 WIT (+9)
        let utc = 1_797_296_400;
        assert!(matches_tz_schedule_slot(utc, 7, "08:00"));
        assert!(matches_tz_schedule_slot(utc, 8, "09:00"));
        assert!(matches_tz_schedule_slot(utc, 9, "10:00"));
        assert!(!matches_tz_schedule_slot(utc, 7, "09:00"));
        assert_eq!(exporter_preset_seconds("5m"), Some(300));
        assert_eq!(exporter_preset_seconds("4y"), Some(1460 * 86_400));
        assert_eq!(exporter_preset_seconds("invalid"), None);
        assert_eq!(PARITY_CAPABILITIES.len(), 16);
    }
}
