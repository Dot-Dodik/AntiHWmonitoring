# AntiHWmonitoring 10.1.0

Versi `10.1.0` menghadirkan login username/password gaya Checkmk Raw (`src/auth_local.rs`, skema migrasi revisi 22, sesi cookie `HttpOnly` lintas `/`, `/noc`, dan `/export`), manajemen user RBAC (`Users & passwords`), tampilan 8 kolom `All hosts` (`State | Host | Icons | OK | Wa | Un | Cr | Pd`), tabel 7 kolom `Services of host` dengan grafik `<svg>` inline, `Summary`, dan `Perf-O-Meter`, serta parser `<<<local>>>` Checkmk dan `checks.summary`.

## Gerbang rilis yang teruji pada v10.1.0

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` (termasuk unit test `src/auth_local.rs`, `src/compat.rs`, `src/scheduler.rs`, `src/retention.rs`, `src/parity.rs`, `src/capacity.rs`, `src/cutover.rs`, dan `src/xlsx.rs`).
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, `compose.ghcr.yaml`), `scripts/smoke.py` Tahap 1 sampai 12, `scripts/verify-addon-parity.py`, `scripts/simulate-production.py`, `tests/dashboard.cjs`, dan upgrade multi-baseline dari `v1.0.0` sampai `v10.0.0` ke skema revisi 22.
- Pemeriksaan identitas rilis (`scripts/release-check.py 10.1.0`), static CRT Windows, `.msi` WiX, `.deb`, `.rpm`, dan `.apk` signed.

## Gerbang operasional sebelum penghentian Checkmk

- Uji fisik `python3 scripts/endurance.py 24h` pada mesin lab terpisah (`>= 12 vCPU / 16 GiB RAM`) jika target beban melebihi batas OMV `i3-7100`.
- Eksekusi `sh scripts/preflight-cutover.sh` dan persetujuan tertulis pemilik server sebelum mengubah `notification_authority` dari `checkmk` ke `rustmon` pada tiap gelombang cutover.
