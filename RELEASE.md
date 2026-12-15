# AntiHWmonitoring 5.0.0

Versi `5.0.0` menuntaskan fase Setup pada Checkmk Ultimate dengan menambahkan skema migrasi revisi 18 (`snmp_rules`, `pending_changes`), antrean aktivasi atau pembatalan perubahan Setup (`/api/ultimate/changes*`), pengelolaan aturan SNMPv2c/v3 per site dan pola host (`/api/ultimate/snmp-rules*`), penemuan layanan per host (`POST /api/ultimate/hosts/{id}/discover` untuk `monitored`, `undecided`, dan `vanished`), uji kompatibilitas parser agen Checkmk Raw (`POST /api/ultimate/checkmk/test`), serta penyelarasan identitas installer `.msi`, `.deb`, `.rpm`, dan Android `.apk` signed ke `5.0.0`.

## Gerbang rilis yang teruji pada v5.0.0

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` di Linux, Windows, dan Android JNI.
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, dan `compose.ghcr.yaml`).
- Uji integrasi Compose (`tests/sla.sh`, `scripts/smoke.py` Tahap 1 sampai 6, `tests/dashboard.cjs`), failover HAProxy, replika produksi 68 host / 1.515 layanan (`scripts/simulate-production.py --self-test`), verifikasi paritas AddOn (`scripts/verify-addon-parity.py`), benchmark burst 10.000 host (`scripts/benchmark.py`), serta upgrade multi-baseline (`v1.0.0`, `v1.8.0`, `v2.1.0`, `v3.0.0`, dan `v4.0.0` ke skema revisi 18).
- Pemeriksaan identitas rilis (`scripts/release-check.py 5.0.0`), static CRT Windows, `.msi` WiX, `.deb`, `.rpm`, dan `.apk` signed.

## Gerbang operasional yang tetap terpisah dari CI

- Uji ketahanan fisik 24 jam penuh untuk 10.000 host (`v9.0`) di mesin lab khusus (`scripts/verify-endurance.py`).
- Pemindahan bertahap beban Checkmk produksi ke server OMV (`v10.0`) sesuai persetujuan pemilik server.
