# AntiHWmonitoring 9.0.0

Versi `9.0.0` melengkapi instrumen validasi kapasitas satu server (`10.000` host) dan perhitungan biaya per modul melalui `src/capacity.rs`, endpoint `GET /api/ultimate/capacity`, opsi `--batch` pada `scripts/endurance.py`, Tahap 10 di `scripts/smoke.py`, serta modal **10k capacity** di `web/index.html` sambil menjaga batas aman host untuk OMV `i3-7100`.

## Gerbang rilis yang teruji pada v9.0.0

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` (termasuk unit test `src/capacity.rs`).
- Validasi konfigurasi Compose, `scripts/smoke.py` Tahap 1 sampai 10, `tests/dashboard.cjs`, dan upgrade multi-baseline hingga `v8.0.0`.
- Pemeriksaan identitas rilis (`scripts/release-check.py 9.0.0`).

## Gerbang operasional yang tetap terpisah dari CI

- Eksekusi fisik `python3 scripts/endurance.py 24h` selama 24 jam penuh (7,2 juta sampai 14,4 juta laporan) dan verifikasi via `scripts/verify-endurance.py` di mesin lab terpisah sebelum mengklaim kapasitas produksi 10.000 host atau melanjutkan ke cutover `v10.0`.
