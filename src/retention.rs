//! Multi-tier retention policy validation, storage projection, and SLA aggregation helpers.

pub fn validate_tiers(
    raw_days: i32,
    m5_days: i32,
    hourly_days: i32,
    daily_days: i32,
    audit_days: i32,
) -> bool {
    (1..=90).contains(&raw_days)
        && (7..=180).contains(&m5_days)
        && (30..=1465).contains(&hourly_days)
        && (90..=3650).contains(&daily_days)
        && (30..=1465).contains(&audit_days)
        && raw_days <= m5_days
        && m5_days <= hourly_days
        && hourly_days <= daily_days
}

/// Estimates raw, 5-minute, hourly, daily, and total storage bytes for a fleet.
/// Uses PostgreSQL tuple header + index overhead approximations per sample/rollup row.
pub fn estimate_storage_bytes(
    hosts: u64,
    services_per_host: u64,
    raw_days: u64,
    m5_days: u64,
    hourly_days: u64,
    daily_days: u64,
) -> (u64, u64, u64, u64, u64) {
    let total_checks = hosts.saturating_mul(services_per_host);
    // 1,440 samples/check/day at 60s cadence (~72 bytes including BRIN + heap tuple header).
    let raw_b = total_checks
        .saturating_mul(1440)
        .saturating_mul(raw_days)
        .saturating_mul(72);
    // 288 buckets/check/day (~96 bytes including composite PK).
    let m5_b = total_checks
        .saturating_mul(288)
        .saturating_mul(m5_days)
        .saturating_mul(96);
    // 24 buckets/check/day (~96 bytes including composite PK).
    let hourly_b = total_checks
        .saturating_mul(24)
        .saturating_mul(hourly_days)
        .saturating_mul(96);
    // 1 bucket/check/day (~96 bytes including composite PK).
    let daily_b = total_checks.saturating_mul(daily_days).saturating_mul(96);
    let total_b = raw_b
        .saturating_add(m5_b)
        .saturating_add(hourly_b)
        .saturating_add(daily_b);
    (raw_b, m5_b, hourly_b, daily_b, total_b)
}

pub fn compute_sla_pct(ok_n: u64, warn_n: u64, crit_n: u64) -> f64 {
    let total = ok_n.saturating_add(warn_n).saturating_add(crit_n);
    if total == 0 {
        return 100.0;
    }
    ((ok_n as f64 * 100.0) / total as f64 * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_validation_enforces_bounds_and_order() {
        assert!(validate_tiers(7, 30, 365, 1465, 90));
        assert!(!validate_tiers(40, 30, 365, 1465, 90));
        assert!(!validate_tiers(7, 30, 400, 365, 90));
        assert!(!validate_tiers(0, 30, 365, 1465, 90));
    }

    #[test]
    fn sla_and_storage_projection() {
        assert_eq!(compute_sla_pct(0, 0, 0), 100.0);
        assert_eq!(compute_sla_pct(950, 30, 20), 95.0);
        let (raw_b, m5_b, hourly_b, daily_b, total_b) =
            estimate_storage_bytes(10_000, 25, 7, 30, 365, 1465);
        assert_eq!(total_b, raw_b + m5_b + hourly_b + daily_b);
        assert!(total_b > raw_b && m5_b > daily_b && hourly_b > daily_b);
    }
}
