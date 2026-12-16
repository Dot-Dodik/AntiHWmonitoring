# AntiHWmonitoring 10.0.0

Versi `10.0.0` menutup rangkaian implementasi fitur roadmap dengan menghadirkan skema migrasi revisi 21 (`cutover_batches`), modul pengaman otoritas notifikasi tunggal (`src/cutover.rs`), endpoint `/api/ultimate/cutover*`, skrip preflight hanya-baca Ubuntu/OMV (`scripts/preflight-cutover.sh`), menu **Production cutover** di `web/index.html`, Tahap 11 di `scripts/smoke.py`, baseline upgrade hingga `v9.0.0`, dan dokumen [PRD.md](PRD.md).

## Gerbang rilis yang teruji pada v10.0.0

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` (termasuk unit test `src/scheduler.rs`, `src/retention.rs`, `src/parity.rs`, `src/capacity.rs`, `src/cutover.rs`, dan `src/xlsx.rs`).
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, `compose.ghcr.yaml`), `scripts/smoke.py` Tahap 1 sampai 11, `scripts/verify-addon-parity.py`, `scripts/simulate-production.py`, `tests/dashboard.cjs`, dan upgrade multi-baseline dari `v1.0.0` sampai `v9.0.0` ke skema revisi 21.
- Pemeriksaan identitas rilis (`scripts/release-check.py 10.0.0`), static CRT Windows, `.msi` WiX, `.deb`, `.rpm`, dan `.apk` signed.

## Gerbang operasional sebelum penghentian Checkmk

- Uji fisik `python3 scripts/endurance.py 24h` pada mesin lab terpisah (`>= 12 vCPU / 16 GiB RAM`) jika target beban melebihi batas OMV `i3-7100`.
- Eksekusi `sh scripts/preflight-cutover.sh` dan persetujuan tertulis pemilik server sebelum mengubah `notification_authority` dari `checkmk` ke `rustmon` pada tiap gelombang cutover.
