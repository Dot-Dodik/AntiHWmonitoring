# AntiHWmonitoring 2.1.0

Versi `2.1.0` menyatukan NOC Command Center, Cardbook eskalasi multi-kanal, dan Historical Excel Exporter (`.xlsx` plus `LineChart` native) ke dalam biner `server` yang sama tanpa menambah dependensi crate pihak ketiga, sambil mempertahankan format agen JSON v1 dan v2, nama volume Compose, kompatibilitas skema migrasi mulai revisi 13 (dengan revisi 14 dan 15), serta paket agen dari seri 1.x dan 2.0.0.

## Gerbang rilis

- Semua unit test, Clippy (`-D warnings`), Compose, dashboard, failover, paket agen, SNMP, LDAP, webhook, NOC/XLSX smoke test, upgrade sintetis, dan benchmark 10.000 host harus lulus.
- `scripts/test-upgrade.py` harus berhasil dua kali untuk basis `v1.0.0` dan `v1.8.0` tanpa kehilangan histori, ACK, aturan, atau alias host.
- `scripts/release-check.py 2.1.0` memastikan seluruh identitas versi sama, container berjalan sebagai UID 10001, dan repositori tidak melacak materi kunci atau signing.
- APK rilis CI biasa tetap tanpa tanda tangan. Workflow `Android signed release` hanya dapat dijalankan melalui environment terlindungi dengan keystore tetap yang tidak pernah masuk repositori. Validasi perangkat fisik tetap dilakukan di luar CI.

## Uji ketahanan ditunda

Uji 24 jam tidak menjadi syarat rilis `2.1.0`. Belum ada bukti lengkap untuk 7.200.000 laporan dari 10.000 host selama 86.400 detik tanpa putus. Saat uji dilanjutkan, verifikasi log dengan `scripts/verify-endurance.py`.

## Batasan yang masih berlaku

Klaster PostgreSQL eksternal tetap membutuhkan pengelola untuk fencing, promosi primary, dan pemulihan replika. APK Android hanya mengantre selama aktivitas hidup. TLS publik, penyimpanan rahasia, signing paket, dan pengujian perangkat fisik tetap menjadi tanggung jawab lingkungan penerapan.
