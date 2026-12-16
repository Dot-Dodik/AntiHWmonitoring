//! Single-server 10,000-host capacity modeling, hardware tier classification,
//! and per-module cost comparison helpers (without inflating coexisting OMV limits).

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WorkloadProjection {
    pub hosts: u64,
    pub services_per_host: u64,
    pub interval_secs: u64,
    pub total_services: u64,
    pub reports_per_sec: f64,
    pub reports_per_day: u64,
    pub evals_per_sec: f64,
    pub evals_per_day: u64,
}

pub fn project_workload(
    hosts: u64,
    services_per_host: u64,
    interval_secs: u64,
) -> WorkloadProjection {
    let safe_int = interval_secs.max(1);
    let total_services = hosts.saturating_mul(services_per_host);
    let reports_per_sec = ((hosts as f64 / safe_int as f64) * 100.0).round() / 100.0;
    let reports_per_day = hosts.saturating_mul(86_400 / safe_int);
    let evals_per_sec = ((total_services as f64 / safe_int as f64) * 100.0).round() / 100.0;
    let evals_per_day = total_services.saturating_mul(86_400 / safe_int);
    WorkloadProjection {
        hosts,
        services_per_host,
        interval_secs: safe_int,
        total_services,
        reports_per_sec,
        reports_per_day,
        evals_per_sec,
        evals_per_day,
    }
}

pub fn classify_hardware_tier(cpu_threads: u32, ram_mib: u64) -> (&'static str, u64, &'static str) {
    if cpu_threads < 6 || ram_mib < 8192 {
        (
            "entry-coexistence",
            1500,
            "Mesin berbagi beban produksi seperti OMV i3-7100; batasi <= 1.500 host dan jalankan uji 10.000 host di mesin lab terpisah",
        )
    } else if cpu_threads < 12 || ram_mib < 16384 {
        (
            "mid-scale",
            5000,
            "Memadai untuk 5.000 host aktif dengan PostgreSQL terdedikasi",
        )
    } else {
        (
            "enterprise-10k-ready",
            10000,
            "Memenuhi syarat uji ketahanan fisik 10.000 host 24 jam dengan NVMe lokal",
        )
    }
}

pub fn module_cost_profiles() -> [(&'static str, &'static str, f64, &'static str); 4] {
    [
        (
            "core-ingest",
            "Ingest v2 + Scheduler + Dashboard",
            1.0,
            "Default wajib",
        ),
        (
            "core+rollups",
            "Core + Rollup 5m/1h/1d (ENABLE_ROLLUPS=1)",
            1.18,
            "Menambah ~18% beban I/O tulis agregasi",
        ),
        (
            "core+noc",
            "Core + NOC Command Worker (ENABLE_NOC_WORKER=1)",
            1.06,
            "Overhead ringan per tick eskalasi & jadwal",
        ),
        (
            "full-ultimate",
            "Seluruh modul Ultimate + Rollups + NOC + Exporter",
            1.25,
            "Profil penuh pada lab >= 12 vCPU / 16 GiB RAM",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_projections_match_roadmap() {
        let p = project_workload(10_000, 25, 60);
        assert_eq!(p.total_services, 250_000);
        assert_eq!(p.reports_per_day, 14_400_000);
        assert_eq!(p.evals_per_day, 360_000_000);
        assert!((p.evals_per_sec - 4166.67).abs() < 0.01);
    }

    #[test]
    fn hardware_tiers_protect_omv_host() {
        let (tier_omv, cap_omv, _) = classify_hardware_tier(4, 7782);
        assert_eq!((tier_omv, cap_omv), ("entry-coexistence", 1500));
        let (tier_mid, cap_mid, _) = classify_hardware_tier(8, 12288);
        assert_eq!((tier_mid, cap_mid), ("mid-scale", 5000));
        let (tier_lab, cap_lab, _) = classify_hardware_tier(16, 32768);
        assert_eq!((tier_lab, cap_lab), ("enterprise-10k-ready", 10000));
        assert_eq!(module_cost_profiles().len(), 4);
    }
}
