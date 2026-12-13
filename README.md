# RustMon 0.1.0

Monitoring Linux untuk lab privat. Ekstrak ZIP dan gunakan isi direktori RustMon sebagai root repository GitHub. Paket berisi kode sumber lengkap untuk versi awal ini. Implementasi independen ini belum setara Checkmk Enterprise.

## Jalankan dengan Docker Compose

Gunakan Linux, macOS atau WSL dengan Docker, Compose v2 yang mendukung --wait, sh dan OpenSSL. Build pertama mengunduh image dan dependensi Rust. Dari folder berisi compose.yaml jalankan berikut ini.

```sh
sh scripts/init.sh
docker compose config --quiet
docker compose build server
docker compose up -d --wait
docker compose ps
```

Buka [dashboard lokal](http://127.0.0.1:8080). Ambil nilai ADMIN_TOKEN dari file .env lokal dan masukkan ke form login. Tunggu sekitar 15 detik untuk laporan pertama. Klik satu service untuk melihat grafik dan event. Untuk masalah WARN, CRIT atau UNKNOWN, tulis catatan lalu klik Acknowledge. ACK hilang otomatis ketika status berubah. Refresh browser untuk keluar.

File .env dibuat dengan nilai acak. Skrip tidak menimpa konfigurasi lama. Jangan unggah .env, salinan backup atau token ke GitHub. Jika DB sudah diinisialisasi, mengganti DB_PASSWORD di .env saja tidak mengganti password dalam volume PostgreSQL.

Port dashboard hanya terikat di loopback host Docker. Pada server remote gunakan tunnel privat ke port lokal tersebut. Ganti PORT di .env jika 8080 sudah terpakai. Jangan membuka endpoint HTTP ini ke internet. Login menggunakan bearer token operator tunggal di memori halaman. Agen memakai token bersama yang berbeda, tanpa identitas per host. Gunakan hanya di lingkungan tepercaya.

## Apa yang berjalan

| Layanan | Tugas |
|---|---|
| db | PostgreSQL 16 dengan named volume pgdata. Tidak ada port DB yang dipublikasikan |
| server | Rust, Axum, Tokio dan tokio-postgres. Menyajikan API dan halaman HTML/CSS/JavaScript yang tertanam dalam binary |
| collector | Binary Rust agent mengirim satu laporan setiap sekitar 15 detik melalui jaringan internal Compose |

Collector membaca CPU selama satu detik dari /proc/stat, memori dari MemAvailable dan MemTotal, serta ruang terpakai filesystem / dari df. Di dalam container, metrik mengikuti apa yang terlihat dari lingkungan container. Angka tersebut tidak selalu mewakili batas cgroup atau filesystem root mesin fisik. Untuk memantau mesin Linux secara langsung, jalankan binary agen di mesin tersebut.

CPU, memori dan disk memakai ambang tetap 80% WARN dan 95% CRIT. Mesin menerapkan perubahan langsung. Jika tidak ada laporan selama 180 detik, pemeriksaan berkala setiap 15 detik menandai status UNKNOWN. Nilai yang ditampilkan tetap observasi terakhir. ACTIVE menandakan laporan masih baru dan tidak memastikan semua service OK. Identitas unik terdiri dari site, host dan service. Gunakan nama host berbeda per site. Filter pencarian dan status hanya mengubah tabel. Statistik atas mengikuti site yang dipilih.

Retensi sampel 24 jam dan riwayat event 30 hari, dibersihkan per jam. Grafik menampilkan maksimal 120 sampel dengan jarak horizontal seragam per observasi. Tabel menampilkan 50 service per halaman. Ringkasan site belum melakukan replikasi antarserver.

## Agen Linux di luar container

Dengan Rust 1.88 dan Cargo, jalankan perintah berikut pada host Linux yang memiliki akses privat ke server. Contoh ini memakai loopback pada mesin yang sama dan mengasumsikan AGENT_TOKEN telah ditetapkan di lingkungan proses. Jangan menyalin token admin atau password database ke agen.

```sh
cargo build --release --locked --bin agent
SITE=Jakarta MONITOR_HOST=db-01 INTERVAL=60 SERVER_ADDR=127.0.0.1:8080 target/release/agent
```

SERVER_ADDR berbentuk host:port HTTP tanpa skema. Untuk mesin lain gunakan tunnel privat yang meneruskan port lokal. Nama site dan host menerima huruf ASCII, digit, titik, tanda minus dan garis bawah, maksimum 100 karakter. Interval dibatasi 5–120 detik. Tambahkan --once untuk satu laporan.

## Operasi

```sh
docker compose logs --tail=100 server collector
curl -fsS http://127.0.0.1:8080/healthz
docker compose exec -T db pg_dump -U rustmon -Fc rustmon > rustmon.dump
docker compose down
```

Perintah down mempertahankan volume. Hindari opsi -v jika data masih dibutuhkan. Simpan dump di lokasi privat. Untuk pembaruan, buat backup, build ulang server dan jalankan docker compose up -d --wait --force-recreate. Bergantung pada waktu build dan ketersediaan registry, proses pertama dapat memakan waktu beberapa menit.

## Pengujian

```sh
cargo fmt --check
cargo test --locked
cargo build --release --locked
```

Uji berikut menambah host sintetis di site ci. Gunakan hanya pada instance uji bersih dengan collector aktif dan port 8080. Perlukan Python 3 dan Node.js 22+ dengan npm. Muat hanya .env yang dihasilkan sendiri.

```sh
set -a
. ./.env
set +a
python3 scripts/smoke.py
npm ci --prefix tests --ignore-scripts
node tests/dashboard.cjs
```

GitHub Actions menjalankan build, unit test dan integrasi Compose di runner sementara. Tes dashboard memakai jsdom. Periksa hasil workflow setelah push. ZIP tidak menyertakan binary, direktori target, node_modules, image atau file rahasia.

## Peta kode

- src/bin/server.rs menangani API, stale check dan retensi.
- src/bin/agent.rs mengoleksi metrik Linux.
- src/lib.rs berisi tipe laporan, validasi dan aturan status.
- src/schema.sql, report.sql dan dashboard.sql memuat skema aktual serta query.
- web/index.html adalah UI operasional. Build ulang binary setelah mengedit halaman.
- docs/preview.html adalah demo desain lama dengan data fiktif. Buka terpisah, tanpa token.
- Empat dokumen Markdown di docs merupakan rancangan jangka panjang untuk 10.000 host. Skema di dokumen desain bukan migrasi aplikasi ini. Jangan menjalankan DDL tersebut pada database aplikasi.

## Endpoint

| Method | Path | Akses |
|---|---|---|
| GET | /healthz | Tanpa token, memeriksa koneksi database |
| POST | /api/ingest | AGENT_TOKEN, JSON site, host, cpu, memory, disk dalam persen |
| GET | /api/dashboard?site=&status=&q=&page=0 | ADMIN_TOKEN, halaman dimulai dari nol |
| GET | /api/checks/{id} | ADMIN_TOKEN, detail, sampel dan event |
| POST | /api/checks/{id}/ack | ADMIN_TOKEN, JSON note dan changed dari detail terbaru. Note kosong menghapus ACK |

Gunakan Authorization dengan skema Bearer. Status 409 berarti insiden telah berubah dan detail harus dimuat ulang. Lihat scripts/smoke.py untuk contoh permintaan.

## Batas versi ini

Belum ada uji kapasitas 10.000 host. Satu koneksi PostgreSQL dan penulisan setiap sampel sesuai untuk percobaan kecil. Belum ada HA, antrean offline, retry SOFT/HARD, RBAC, mTLS, SNMP, agen Windows, integrasi agen Checkmk, notifikasi eksternal, Agent Bakery, BI, laporan SLA atau editor ruleset. Frontend masih JavaScript. Evaluasi kebutuhan ini sebelum pemakaian produksi.

## Upload ke GitHub

Ekstrak dulu. Unggah seluruh isi folder, termasuk .github, .gitignore dan .dockerignore. Jika memakai Git dengan repository kosong, jalankan dari root proyek setelah mengganti URL contoh.

```sh
git init -b main
git add .
git status --short
git commit -m "Initial RustMon Linux monitoring MVP"
git remote add origin https://github.com/USERNAME/REPOSITORY.git
git push -u origin main
```
