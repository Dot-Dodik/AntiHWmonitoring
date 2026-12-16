# AntiHWmonitoring 10.1.2

Versi `10.1.2` memulihkan kelulusan seluruh workflow GitHub Actions (`Rust and Compose`, `Windows agent`, `Android agent`, `Publish Container Image (GHCR)`, dan `Release packages`) dengan perbaikan Rust `1.88.0` (`clippy::uninlined-format-args`), status HTTP `401` pada password kosong di `/api/login`, jembatan JNI Android (`android/bridge.rs`), definisi properti WiX `.msi` (`installers/wix/hwmonitoring-agent.wxs`), serta serialisasi build GHCR.

## Gerbang rilis yang teruji pada v10.1.2

- `cargo +1.88.0 fmt --check`, `cargo +1.88.0 clippy --locked --all-targets -- -D warnings`, `cargo +1.88.0 test --locked`, `cargo test --manifest-path android/Cargo.toml --locked`, dan `python scripts/package-agent.py windows` (`.msi` WiX + `.zip` static CRT).
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, `compose.ghcr.yaml`), `scripts/smoke.py` Tahap 1 sampai 12, `scripts/verify-addon-parity.py`, `scripts/simulate-production.py`, `tests/dashboard.cjs`, dan upgrade multi-baseline dari `v1.0.0` sampai `v10.0.0` ke skema revisi 22.
- Pemeriksaan identitas rilis (`scripts/release-check.py 10.1.2`), `.deb`, `.rpm`, `.msi`, dan `.apk` signed.

## Gerbang operasional sebelum penghentian Checkmk

- Uji fisik `python3 scripts/endurance.py 24h` pada mesin lab terpisah (`>= 12 vCPU / 16 GiB RAM`) jika target beban melebihi batas OMV `i3-7100`.
- Eksekusi `sh scripts/preflight-cutover.sh` dan persetujuan tertulis pemilik server sebelum mengubah `notification_authority` dari `checkmk` ke `rustmon` pada tiap gelombang cutover.
