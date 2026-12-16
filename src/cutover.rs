//! Production cutover decision engine guaranteeing single notification authority,
//! verified database backup, explicit owner sign-off, and drift/latency abort gates.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoverDecision {
    Promote,
    Hold,
    AbortRollback,
}

impl CutoverDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Promote => "promote",
            Self::Hold => "hold",
            Self::AbortRollback => "abort_rollback",
        }
    }

    pub fn next_status(&self) -> &'static str {
        match self {
            Self::Promote => "promoted",
            Self::Hold => "observing",
            Self::AbortRollback => "aborted",
        }
    }
}

pub fn recommended_authority(status: &str) -> &'static str {
    if status == "promoted" {
        "rustmon"
    } else {
        "checkmk"
    }
}

pub fn evaluate_cutover_gate(
    drift_pct: f64,
    p95_ms: f64,
    duplicate_alerts: i32,
    has_backup: bool,
    has_owner_approval: bool,
) -> (CutoverDecision, &'static str) {
    if !drift_pct.is_finite() || !p95_ms.is_finite() {
        return (
            CutoverDecision::AbortRollback,
            "Metrik drift atau latensi tidak valid",
        );
    }
    if duplicate_alerts > 0 {
        return (
            CutoverDecision::AbortRollback,
            "Terdeteksi notifikasi ganda; pertahankan Checkmk sebagai pengirim tunggal dan hentikan pilot",
        );
    }
    if drift_pct > 1.0 {
        return (
            CutoverDecision::AbortRollback,
            "Selisih status terhadap Checkmk melebihi 1.0%; kembalikan kelompok host ke Checkmk",
        );
    }
    if p95_ms > 500.0 {
        return (
            CutoverDecision::AbortRollback,
            "Latensi p95 melebihi ambang 500 ms; tahan cutover dan periksa beban server",
        );
    }
    if !has_backup {
        return (
            CutoverDecision::Hold,
            "Cadangan pg_dump pra-upgrade belum tercatat",
        );
    }
    if !has_owner_approval {
        return (
            CutoverDecision::Hold,
            "Persetujuan eksplisit pemilik server belum diisi",
        );
    }
    (
        CutoverDecision::Promote,
        "Seluruh gerbang keamanan cutover terpenuhi; otoritas notifikasi dapat dipindahkan ke AntiHWmonitoring",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cutover_safety_gates_and_authority() {
        assert_eq!(
            evaluate_cutover_gate(0.0, 120.0, 1, true, true).0,
            CutoverDecision::AbortRollback
        );
        assert_eq!(
            evaluate_cutover_gate(1.5, 120.0, 0, true, true).0,
            CutoverDecision::AbortRollback
        );
        assert_eq!(
            evaluate_cutover_gate(0.2, 650.0, 0, true, true).0,
            CutoverDecision::AbortRollback
        );
        assert_eq!(
            evaluate_cutover_gate(0.2, 120.0, 0, false, true).0,
            CutoverDecision::Hold
        );
        assert_eq!(
            evaluate_cutover_gate(0.2, 120.0, 0, true, false).0,
            CutoverDecision::Hold
        );
        assert_eq!(
            evaluate_cutover_gate(0.2, 120.0, 0, true, true).0,
            CutoverDecision::Promote
        );
        assert_eq!(recommended_authority("promoted"), "rustmon");
        assert_eq!(recommended_authority("observing"), "checkmk");
        assert_eq!(recommended_authority("aborted"), "checkmk");
    }
}
