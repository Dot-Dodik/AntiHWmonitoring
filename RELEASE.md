# AntiHWmonitoring 4.0.0

Versi `4.0.0` melengkapi fondasi `v3.0.0` dengan pipeline kontainer GHCR untuk auto-update OMV/Ubuntu tanpa kompilasi lokal (`compose.ghcr.yaml`, `scripts/auto-update.sh`, `scripts/restore-backup.sh`), skema migrasi revisi 17 (`samples_5m`, `samples_daily`, `rollout_campaigns`, `rollout_hosts`), batch ingest (`POST /api/ingest/batch`), adaptor protokol Checkmk Raw (`cmk:` & `/api/ingest/checkmk`), Prometheus (`/api/ingest/prometheus`), serta OTLP (`/api/ingest/otel`), endpoint `/api/ultimate/storage` dan `/api/ultimate/compliance`, perbaikan `Snapshot.inventory` untuk `snmp.rs`, `plugins.rs`, dan `android/bridge.rs`, serta skrip verifikasi `scripts/verify-addon-parity.py` dan `scripts/benchmark-modules.py`.

## Gerbang rilis yang teruji pada v4.0.0

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` di Linux, Windows, dan Android JNI.
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, dan `compose.ghcr.yaml`).
- Uji integrasi Compose (`tests/sla.sh`, `scripts/smoke.py` Tahap 1 sampai 5, `tests/dashboard.cjs`), failover HAProxy, replika produksi 68 host / 1.515 layanan (`scripts/simulate-production.py --self-test`), verifikasi paritas AddOn (`scripts/verify-addon-parity.py`), benchmark burst 10.000 host (`scripts/benchmark.py`), serta upgrade multi-baseline (`v1.0.0`, `v1.8.0`, `v2.1.0`, `v3.0.0` ke skema revisi 17).
- Pemeriksaan identitas rilis (`scripts/release-check.py 4.0.0`), static CRT Windows, `.msi` WiX, `.deb`, `.rpm`, dan `.apk` signed.

## Gerbang operasional yang tetap terpisah dari CI

- Uji ketahanan fisik 24 jam penuh untuk 10.000 host (`v9.0`) di mesin lab khusus (`scripts/verify-endurance.py`).
- Pemindahan bertahap beban Checkmk produksi ke server OMV (`v10.0`) sesuai persetujuan pemilik server.
