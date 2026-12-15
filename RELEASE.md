# AntiHWmonitoring 6.0.0

Versi `6.0.0` menghadirkan mesin penjadwalan & state machine Rust mandiri untuk target operasi 5.000 host melalui modul `src/scheduler.rs`, skema migrasi revisi 19 (`consecutive_failures`, `last_poll_error`), retry backoff eksponensial + jitter serta auto-recovery pada `src/management.rs` dan `src/claim.sql`, endpoint telemetri `GET /api/ultimate/scheduler`, tampilan modal Scheduler di `web/index.html`, serta simulator 5.000 host (`scripts/simulate-production.py --scheduler-5000`) tanpa ketergantungan Nagios Core.

## Gerbang rilis yang teruji pada v6.0.0

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` di Linux, Windows, dan Android JNI (termasuk unit test `src/scheduler.rs`).
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, dan `compose.ghcr.yaml`).
- Uji integrasi Compose (`tests/sla.sh`, `scripts/smoke.py` Tahap 1 sampai 7, `tests/dashboard.cjs`), failover HAProxy, replika produksi 68 host / 1.515 layanan (`scripts/simulate-production.py --self-test`), simulator 5.000 host (`--scheduler-5000`), verifikasi paritas AddOn (`scripts/verify-addon-parity.py`), benchmark burst 10.000 host (`scripts/benchmark.py`), serta upgrade multi-baseline (`v1.0.0`, `v1.8.0`, `v2.1.0`, `v3.0.0`, `v4.0.0`, dan `v5.0.0` ke skema revisi 19).
- Pemeriksaan identitas rilis (`scripts/release-check.py 6.0.0`), static CRT Windows, `.msi` WiX, `.deb`, `.rpm`, dan `.apk` signed.

## Gerbang operasional yang tetap terpisah dari CI

- Uji ketahanan fisik 24 jam penuh untuk 10.000 host (`v9.0`) di mesin lab khusus (`scripts/verify-endurance.py`).
- Pemindahan bertahap beban Checkmk produksi ke server OMV (`v10.0`) sesuai persetujuan pemilik server.
