# AntiHWmonitoring 10.1.1

Versi `10.1.1` memuluskan build Docker dan CI (`cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`) untuk seluruh fitur `v10.1.0` (login username/password gaya Checkmk Raw, sesi cookie `HttpOnly`, CRUD User RBAC, tabel `All hosts` 8 kolom, `Services of host` 7 kolom + grafik inline + `Perf-O-Meter`, serta parser `<<<local>>>`).

## Gerbang rilis yang teruji pada v10.1.1

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` (42 unit test lulus penuh lintas library, `agent`, dan `server`).
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, `compose.ghcr.yaml`), `scripts/smoke.py` Tahap 1 sampai 12, `scripts/verify-addon-parity.py`, `scripts/simulate-production.py`, `tests/dashboard.cjs`, dan upgrade multi-baseline dari `v1.0.0` sampai `v10.0.0` ke skema revisi 22.
- Pemeriksaan identitas rilis (`scripts/release-check.py 10.1.1`), static CRT Windows, `.msi` WiX, `.deb`, `.rpm`, dan `.apk` signed.

## Gerbang operasional sebelum penghentian Checkmk

- Uji fisik `python3 scripts/endurance.py 24h` pada mesin lab terpisah (`>= 12 vCPU / 16 GiB RAM`) jika target beban melebihi batas OMV `i3-7100`.
- Eksekusi `sh scripts/preflight-cutover.sh` dan persetujuan tertulis pemilik server sebelum mengubah `notification_authority` dari `checkmk` ke `rustmon` pada tiap gelombang cutover.
