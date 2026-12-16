# AntiHWmonitoring 10.2.0

Versi `10.2.0` mengadopsi peningkatan utama dari referensi `Dot-Dodik/HWMonitoring` (skema PostgreSQL revisi 23) beserta perbaikan penuh alur `Rust and Compose`: validasi TTL `<<<local:cached(ts,ttl)>>>` dan `Hostname:` pada parser Checkmk Raw, tombol atomik `Accept all` di Service Discovery, simulasi dampak ambang beserta jurnal `rule_history` dan pemulihan atomik, penjadwal laporan harian `.xlsx` berbobot `Semaphore` dan transaksi `REPEATABLE READ READ ONLY`, pemisahan durasi `UNKNOWN` dan `Gap` plus `host_observations`, tata letak widget per akun/site, cache Gradle Android, serta perbaikan tag `pull-demo` di `compose.yaml` dan `?format=csv` di `scripts/verify-addon-parity.py`.

## Gerbang rilis yang teruji pada v10.2.0

- `cargo +1.88.0 fmt --check`, `cargo +1.88.0 clippy --locked --all-targets -- -D warnings`, `cargo +1.88.0 test --locked`, `cargo test --manifest-path android/Cargo.toml --locked`, `python3 scripts/test-agent-recovery.py`, dan `python scripts/package-agent.py windows` (`.msi` WiX + `.zip` static CRT).
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, `compose.ghcr.yaml`), `scripts/smoke.py` Tahap 1 sampai 13, `scripts/verify-addon-parity.py`, `scripts/simulate-production.py`, `tests/dashboard.cjs`, dan upgrade multi-baseline dari `v1.0.0` sampai `v10.1.0` ke skema revisi 23.
- Pemeriksaan identitas rilis (`scripts/release-check.py 10.2.0`), `.deb`, `.rpm`, `.msi`, dan `.apk` signed.

## Gerbang operasional sebelum penghentian Checkmk

- Uji fisik `python3 scripts/endurance.py 24h` pada mesin lab terpisah (`>= 12 vCPU / 16 GiB RAM`) jika target beban melebihi batas OMV `i3-7100`.
- Eksekusi `sh scripts/preflight-cutover.sh` dan persetujuan tertulis pemilik server sebelum mengubah `notification_authority` dari `checkmk` ke `rustmon` pada tiap gelombang cutover.
