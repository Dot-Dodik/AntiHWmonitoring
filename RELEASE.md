# AntiHWmonitoring 3.0.0

Versi `3.0.0` menghadirkan konsol operasional bergaya Checkmk Ultimate, pemisahan state Host (`UP`/`DOWN`/`UNREACHABLE`) dan Service (`OK`/`WARN`/`CRIT`/`UNKNOWN`) dengan transisi `SOFT`/`HARD`, pohon inventaris HW/SW, aksi massal idempoten dengan pratinjau sasaran, agregasi sampel per jam (`samples_hourly`), simulator replika produksi (`68 host` / `1.515 layanan`), dan installer agen native Windows `.msi` (GUI & silent CLI + Windows Service SCM + static CRT), Linux `.deb`/`.rpm` dengan `postinst`, serta Android signed `.apk`.

Kompatibilitas protokol agen JSON v1/v2, modul native `/noc` dan `/export` `.xlsx`, serta alur migrasi database mulai dari skema v1.0, v1.8, hingga v2.1 (revisi 9, 13, 15 ke revisi 16) tetap dipertahankan.

## Gerbang rilis yang teruji pada v3.0.0

- Unit test Rust (`cargo test --locked`), formatter (`cargo fmt --check`), dan lint (`cargo clippy --locked --all-targets -- -D warnings`) bebas peringatan.
- Uji integrasi Compose (`tests/sla.sh`, `scripts/smoke.py` tahap 1 sampai 4 termasuk `SOFT -> HARD`, inventaris, serial multi-rentang, dan aksi massal idempoten), `tests/dashboard.cjs` (`jsdom` pada alur klasik dan alur Ultimate), serta failover HAProxy (`compose.ha.yaml`).
- Uji terisolasi PostgreSQL lokal: failover database, LDAP, webhook delivery, SNMPv3, recovery antrean agen, worker terdistribusi, benchmark burst 10.000 host (`scripts/benchmark.py`), simulator replika produksi 68 host / 1.515 layanan (`scripts/simulate-production.py --self-test`), uji smoke ketahanan (`scripts/endurance.py smoke`), dan uji upgrade berulang dari `v1.0.0`, `v1.8.0`, dan `v2.1.0` (`scripts/test-upgrade.py`).
- Pemeriksaan identitas rilis (`scripts/release-check.py 3.0.0`) memastikan kesesuaian versi, container non-root `UID 10001`, verifikasi PE static CRT pada binary Windows, dan tidak adanya berkas kunci privat di dalam repositori.

## Gerbang lanjutan yang tetap berada di luar CI otomatis

- Uji ketahanan fisik 24 jam penuh untuk 10.000 host (`v9.0`) pada mesin lab khusus tetap menjadi tahapan terpisah (`scripts/verify-endurance.py`).
- Pemindahan beban produksi Checkmk ke server OMV (`v10.0`) tetap memerlukan jadwal, pencadangan pra-upgrade, dan persetujuan terpisah dari pemilik server.
