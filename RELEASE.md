# AntiHWmonitoring 7.0.0

Versi `7.0.0` menuntaskan lapisan histori jangka panjang dan retensi data melalui skema revisi 20 (`retention_policies` serta indeks BRIN pada `samples_5m`, `samples_hourly`, `samples_daily`), modul `src/retention.rs`, pengaktifan seri rollup `5m` dan rentang `4y`, endpoint SLA agregat (`GET /api/ultimate/sla`), kebijakan retensi dinamis (`GET/POST /api/ultimate/retention`), serta antarmuka **SLA & Retention** pada `web/index.html`.

## Gerbang rilis yang teruji pada v7.0.0

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, dan `cargo test --locked` (termasuk unit test `src/retention.rs`).
- Validasi konfigurasi Compose, `scripts/smoke.py` Tahap 1 sampai 8, `tests/dashboard.cjs`, dan upgrade multi-baseline hingga `v6.0.0` ke skema revisi 20.
- Pemeriksaan identitas rilis (`scripts/release-check.py 7.0.0`).

## Gerbang operasional yang tetap terpisah dari CI

- Verifikasi penuh AddOn (`v8.0`), uji ketahanan fisik 24 jam untuk 10.000 host (`v9.0`), dan migrasi bertahap produksi (`v10.0`).
