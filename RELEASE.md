# AntiHWmonitoring 8.0.0

Versi `8.0.0` menyelesaikan verifikasi menyeluruh modul native **NOC Command Center** (`/noc`) dan **Historical Excel Exporter** (`/export`) dalam satu biner `server` terhadap acuan `AddOn-cmk-Rust` melalui `src/parity.rs`, endpoint `GET /api/ultimate/addon-parity`, perluasan uji `scripts/verify-addon-parity.py` (`WIB`/`WITA`/`WIT`, proteksi CSV formula, 5 cakupan `.xlsx`), dan menu **AddOn parity** di `web/index.html`.

## Gerbang rilis yang teruji pada v8.0.0

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` (termasuk unit test `src/parity.rs`).
- Validasi konfigurasi Compose, `scripts/smoke.py` Tahap 1 sampai 9, `scripts/verify-addon-parity.py`, `tests/dashboard.cjs`, dan upgrade multi-baseline hingga `v7.0.0`.
- Pemeriksaan identitas rilis (`scripts/release-check.py 8.0.0`).

## Gerbang operasional yang tetap terpisah dari CI

- Uji ketahanan fisik 24 jam penuh untuk 10.000 host (`v9.0`) di mesin lab terpisah dan migrasi bertahap produksi (`v10.0`).
