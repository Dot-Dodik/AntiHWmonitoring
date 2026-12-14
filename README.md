# HWMonitoring · RustMon 1.9.0

Monitoring untuk lab privat dengan agen Linux, Windows dan Android. Gunakan direktori yang berisi compose.yaml sebagai root proyek. Implementasi independen ini belum setara Checkmk Enterprise.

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

CPU, memori dan disk memakai ambang bawaan 80% WARN dan 95% CRIT. Mesin menerapkan perubahan langsung. Jika tidak ada laporan selama 180 detik, pemeriksaan berkala setiap 15 detik menandai status UNKNOWN. Nilai yang ditampilkan tetap observasi terakhir. ACTIVE menandakan laporan masih baru dan tidak memastikan semua service OK. Identitas unik terdiri dari site, host dan service. Gunakan nama host berbeda per site. Filter pencarian dan status hanya mengubah tabel. Statistik atas mengikuti site yang dipilih.

Retensi sampel 24 jam dan riwayat event 30 hari, dibersihkan per jam. Grafik menampilkan maksimal 120 sampel dengan jarak horizontal seragam per observasi. Tabel menampilkan 50 service per halaman. Ringkasan site belum melakukan replikasi antarserver.

## Host Management dan Service Discovery

Pilih **Hosts → Add host**. Isi site dan host yang persis sama dengan SITE dan MONITOR_HOST pada agen. Identitas ini tetap. Gunakan alias untuk mengganti nama tampilan. Host baru tanpa laporan berstatus pending. Mode push tetap mendaftarkan host yang belum dikenal secara otomatis bila token agen valid.

| Kontrol | Efek |
|---|---|
| Edit | Ubah alias, mode dan status. Simpan ditolak bila revisi sudah berubah |
| Paused / Archived | Hentikan monitoring, tolak ingest dan sembunyikan dari dashboard. Riwayat mengikuti retensi. Pulihkan dengan Enabled |
| Discovery | Baca inventaris dari laporan terakhir host itu. Tidak memindai jaringan |
| Accept | Mulai merekam sampel tambahan sejak laporan berikutnya |
| Ignore | Keluarkan dari monitoring, pertahankan identitas dan histori lama |
| Refresh / Pull now | Baca ulang inventaris / minta laporan langsung untuk host pull aktif |

CPU, Memory dan Filesystem / aktif otomatis agar agen lama tetap berfungsi. Agen Linux v0.2 juga mengirim CPU.iowait serta Swap jika tersedia. Service tambahan dimulai sebagai new. Agen bisa menyertakan objek services dengan maksimal 64 kunci berisi persentase 0–100, misalnya `"services":{"queue":83.5}`. Dua inventaris lengkap berturut-turut tanpa service menandainya vanished. Untuk service aktif ini berarti UNKNOWN. Saat kembali, ID dan pilihan sebelumnya tetap sama. Field services yang absen atau null menandakan inventaris parsial. Timeout tidak menghapus inventaris.

### Push dan pull

Push adalah default. Agent mengirim POST /api/ingest ke server dengan AGENT_TOKEN. Pada pull, agen hanya menyediakan GET /v1/report memakai PULL_TOKEN tersendiri. Server mengambil snapshot setiap 60 detik dengan timeout 8 detik dan maksimum 32 pengambilan paralel. Pull hanya diizinkan untuk pasangan site/host yang terdaftar pada konfigurasi server. Respons dengan identitas berbeda ditolak. Mengubah mode host di UI tidak mengonfigurasi proses agen. Ubah AGENT_MODE di mesin agen juga dan jalankan ulang.

Gunakan jaringan privat yang tepercaya atau tunnel terenkripsi. HTTP ini tidak menyediakan TLS. Semua agen pull dalam satu instalasi berbagi PULL_TOKEN, gunakan token yang berbeda dari ADMIN_TOKEN dan AGENT_TOKEN. Jangan masukkan token ke alamat, repository, atau antarmuka. Protokol HWMonitoring belum kompatibel langsung dengan Checkmk Agent.

### Coba pull di Docker

Setelah membuat .env dan membangun server, jalankan dari direktori proyek. Skrip berikut menambahkan token untuk instalasi lama bila belum ada. Tidak ada port agen demo yang diterbitkan ke host.

```sh
grep -q '^PULL_TOKEN=' .env || printf '\nPULL_TOKEN=%s\n' "$(openssl rand -hex 32)" >> .env
export COMPOSE_PROFILES=pull-demo
export PULL_TARGETS=lab/pull-demo=pull-demo:9876
docker compose up -d --wait
```

Untuk pemakaian tetap, simpan COMPOSE_PROFILES dan PULL_TARGETS ke .env lokal. Dari **Hosts → Add host**, gunakan site **lab**, host **pull-demo**, mode **Pull**, status **Enabled**. Klik **Save host → Pull now**. Pilih Accept untuk CPU.iowait. Host local/collector tetap menggunakan push.

Untuk agen Linux terpisah, set SITE, MONITOR_HOST, AGENT_MODE=pull, PULL_BIND dan PULL_TOKEN pada proses agent. Default bind 127.0.0.1:9876. Dalam container gunakan alamat yang dapat dijangkau dari server melalui jaringan internal. Format PULL_TARGETS di server adalah daftar dipisahkan koma, misalnya `lab/node01=node01:9876,lab/node02=node02:9876`. Restart server setelah mengubah daftar. Host pull baru belum dijadwalkan sampai ditambahkan di UI.

### Upgrade dari v0.1

Cadangkan database seperti pada bagian Operasi dan pertahankan .env serta volume PostgreSQL. Jalankan git pull --ff-only lalu docker compose build server dan docker compose up -d --wait. Pastikan server dan collector memakai image rustmon:0.2.0. Migrasi otomatis saat startup mengisi tabel host dari checks lama dalam mode push. Riwayat dan ACK tetap ada. Jangan menjalankan dua versi server pada database yang sama.

### API operator

Gunakan ADMIN_TOKEN seperti pada bagian Endpoint. Klien harus memuat ulang setelah HTTP 409. HTTP 422 pada konfigurasi pull berarti target belum didaftarkan.

| Metode | Rute | Permintaan |
|---|---|---|
| GET | /api/hosts | Filter q, site, status, page. Halaman 50 host dengan baris ke-51 sebagai penanda halaman berikut |
| POST | /api/hosts | site, host, alias, mode, status. Untuk mengedit tambahkan id dan revision dari pembacaan terakhir |
| GET | /api/hosts/{id} | Data host dan daftar services |
| POST | /api/hosts/{id}/poll | Tarik laporan dari host pull aktif |
| POST | /api/hosts/{id}/services/{check} | decision active atau ignored, previous, seen dan misses dari inventaris terbaru |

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

- src/management.rs menangani konfigurasi host, inventaris, keputusan service dan penjadwalan pull.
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
| POST | /api/ingest | AGENT_TOKEN, JSON v1 atau v2 |
| GET | /api/dashboard?site=&status=&q=&page=0 | ADMIN_TOKEN, halaman dimulai dari nol |
| GET | /api/checks/{id} | ADMIN_TOKEN, detail, sampel dan event |
| POST | /api/checks/{id}/ack | ADMIN_TOKEN, JSON note dan changed dari detail terbaru. Note kosong menghapus ACK |

Gunakan Authorization dengan skema Bearer. Status 409 berarti insiden telah berubah dan detail harus dimuat ulang. Lihat scripts/smoke.py untuk contoh permintaan.

## Batas versi ini

Uji singkat 10.000 host tersedia di bagian v1.0.0. Failover aplikasi masih memakai satu basis data dan satu gateway. Notifikasi tersedia di dashboard, Bakery menghasilkan profil konfigurasi, dan BI menampilkan ringkasan per site. Sudah tersedia RBAC, SNMPv3 terbatas, webhook opsional dan SLA per layanan. Belum tersedia retry SOFT/HARD, mTLS bawaan atau integrasi agen Checkmk. Frontend memakai JavaScript.

## v0.3.0 · Shared Core dan protokol JSON v2

Upgrade server lebih dulu. Simpan cadangan database dan .env, lalu jalankan
`docker compose up -d --build --wait`. Migrasi otomatis menandai data lama sebagai
persen dan mengizinkan sensor tanpa nilai. Jangan jalankan server lama bersama
server baru pada database ini. Untuk rollback gunakan cadangan sebelum migrasi.

Agent Linux mengirim v2 secara default. Untuk server lama, set `AGENT_PROTOCOL=1`
di lingkungan proses agent. Server v0.3 menerima JSON v1 dan v2 melalui POST
/api/ingest atau saat mengambil GET /v1/report. Nama URL pull tetap sama.
Pilih satu mode per host. Contoh data sintetis dari perangkat mobile berikut
memperlihatkan kontrak untuk pengembangan agen berikutnya.

```json
{
  "version": 2,
  "site": "lab",
  "host": "phone-01",
  "complete": true,
  "metrics": [
    {"id":"Memory","value":54,"unit":"percent","limits":{"warn":80,"crit":95}},
    {"id":"Battery","value":98,"unit":"percent","limits":{"warn":25,"crit":10}},
    {"id":"WiFi","value":-83,"unit":"dbm","limits":{"warn":-70,"crit":-80}},
    {"id":"Temperature","value":null,"unit":"celsius"}
  ]
}
```

- Batasi JSON hingga 16 KiB dan 1–67 metrik unik per laporan. Gunakan ID stabil
  sepanjang 1–100 karakter ASCII berupa huruf, angka, titik, tanda hubung atau garis bawah.
  CPU, Memory dan pengecualian nama `Filesystem /` aktif otomatis dan memakai persen.
  Terima layanan tambahan melalui Hosts. Metrik yang tidak didukung boleh dihilangkan.
- Unit yang diterima adalah percent, dbm, celsius, ms dan seconds. Nilai null berarti
  UNKNOWN dan tidak menghasilkan sampel angka. Riwayat memakai waktu penerimaan server.
- Ambang inklusif. Jika warn lebih besar dari crit maka nilai rendah lebih buruk.
  Tanpa limits, angka valid berstatus OK. Pada contoh, Battery OK dan WiFi CRIT.
- Pakai complete=false untuk laporan parsial. Dua laporan lengkap berturut-turut
  tanpa ID yang sebelumnya ada membuat layanan tersebut vanished.
- src/protocol.rs berisi Snapshot, Metric, Limits, Unit dan normalisasi WireReport.
  Crate rustmon dapat digunakan dengan default-features=false tanpa server dan PostgreSQL.
  Jalankan `cargo test --locked --no-default-features` untuk core, lalu
  `cargo test --locked` untuk build standar. Collector Windows dan aplikasi Android
  belum disertakan. Format teks Checkmk memerlukan adapter tersendiri.

## Agen Linux v0.3.1

Untuk memeriksa data lokal tanpa server atau token, jalankan dari root repo pada Linux
dengan Rust dan GNU coreutils.

```sh
cargo build --locked --release --bin agent
SITE=lab MONITOR_HOST=node-01 target/release/agent --print-report
```

Laporan v2 menambahkan Uptime dalam detik, Inodes.root dalam persen, serta
PSI.cpu.avg60, PSI.memory.avg60 dan PSI.io.avg60 bila kernel menyediakan
/proc/pressure. PSI mengukur persentase waktu ketika sebagian pekerjaan menunggu
sumber daya selama rata-rata 60 detik. Terima metrik baru di inventaris host.

Untuk host dengan systemd, gunakan konfigurasi lokal seperti
`LINUX_SERVICES=nginx.service,postgresql.service` untuk memantau maksimal 16 unit.
Metrik Systemd.<nama>.unavailable memakai 0 saat aktif, 80 saat transisi,
100 saat gagal atau nonaktif, dan UNKNOWN bila status tidak tersedia.
Collector Docker membaca lingkungan container. Pasang agen langsung di host
untuk memantau unit systemd dan filesystem host.

Contoh pemasangan systemd setelah build release di atas. Siapkan
/etc/hwmonitoring/agent.env yang hanya dapat dibaca root, satu KEY=value per baris.
Isi SITE, MONITOR_HOST, AGENT_MODE dan LINUX_SERVICES bila diperlukan.
Untuk push tambahkan SERVER_ADDR dan AGENT_TOKEN. Untuk pull tambahkan
PULL_BIND dan PULL_TOKEN. Jangan masukkan file lingkungan itu ke Git.

```sh
sudo install -m 0755 target/release/agent /usr/local/bin/hwmonitoring-agent
sudo install -m 0644 hwmonitoring-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now hwmonitoring-agent.service
systemctl status hwmonitoring-agent.service
```

Untuk menghentikan agen gunakan `sudo systemctl disable --now hwmonitoring-agent.service`.

## Agen Windows v0.3.2

Pada Windows x64 dengan toolchain Rust MSVC dan Visual Studio Build Tools, jalankan
PowerShell dari folder proyek. Perintah ini hanya membaca metrik lokal.

```powershell
cargo build --release --locked --bin agent
$env:SITE = 'lab'
$env:MONITOR_HOST = 'windows-01'
.\target\release\agent.exe --print-report
```

Collector memakai Win32 untuk mengukur delta CPU selama satu detik, penggunaan RAM
fisik dan volume sistem. ID lama `Filesystem /` dipertahankan sebagai nama volume
sistem pada protokol ini. Volume lokal tetap lainnya muncul sebagai Volume.D dan
seterusnya. V2 juga menyediakan Uptime dan Battery pada perangkat dengan baterai.
Daya tersisa 25% atau lebih rendah memicu WARN dan 10% atau lebih rendah memicu CRIT.

Untuk push, sediakan AGENT_TOKEN dari konfigurasi lokal, set SERVER_ADDR dan
AGENT_MODE=push lalu jalankan agent.exe tanpa --print-report. Gunakan --once untuk
mengirim satu kali. Untuk pull, pilih AGENT_MODE=pull dan sediakan PULL_TOKEN
serta PULL_BIND. Gunakan jaringan privat seperti pada panduan server.
Versi ini berjalan sebagai aplikasi konsol. Belum ada installer Windows Service.
Docker Compose tetap menjalankan server dan collector Linux.

## v0.4.0 · Hybrid dan antrean offline

Perbarui server terlebih dahulu. Mode push dan pull v1/v2 tetap tersedia.
Untuk Linux atau Windows dengan dua jalur, daftarkan target pada PULL_TARGETS
dan pilih Hybrid di Hosts. Jalankan agen dengan AGENT_MODE=hybrid, SITE,
MONITOR_HOST, SERVER_ADDR, PULL_BIND serta AGENT_TOKEN dan PULL_TOKEN yang berbeda.
Android v0.3.3 masih menggunakan push selama aplikasi terlihat.

- Agen mengirim push berkala dan menerima permintaan pull. Penjadwal memeriksa host
  setiap 60 detik, lalu menarik data saat belum ada laporan atau setelah 125 detik
  tanpa laporan. Pull now tetap menghasilkan pengukuran baru.
- Untuk mengaktifkan antrean, set BUFFER_DIR ke direktori privat yang bisa ditulis
  oleh satu proses agen. Pada container gunakan volume persisten dengan hak tulis
  untuk UID agen. Pada unit systemd gunakan StateDirectory=hwmonitoring dan
  BUFFER_DIR=/var/lib/hwmonitoring. Default tanpa antrean.
- Sinkronkan jam agen dan server. Saat push gagal, agen menyimpan JSON lokal tanpa
  header token, hingga 120 laporan per host. Disk penuh atau direktori yang tidak
  dapat ditulis bisa menyebabkan kehilangan data. Batasi akses ke file metrik.
- Setelah push berikutnya berhasil, kirim kembali hingga delapan laporan per siklus
  ke POST /api/replay memakai AGENT_TOKEN dan header X-HW-Sample-Ms berupa epoch
  milidetik. Sampel lebih dari 24 jam dibuang. Waktu lebih dari 60 detik di masa depan
  ditolak. Gunakan jalur privat atau tunnel yang sama seperti untuk push biasa.
- Replay hanya mengisi riwayat service aktif dengan unit yang cocok. Pengulangan
  timestamp yang sama diabaikan per service. Replay tidak mengubah status, ACK,
  keputusan discovery ataupun waktu terakhir host terlihat.

## v0.5.0 · Aturan dan notifikasi dashboard

Pilih layanan aktif di dashboard lalu buka **Aturan ambang**. Masukkan dua
ambang berbeda dan simpan. Contoh baterai tersisa memakai WARN 25 dan CRIT 10,
sedangkan tingkat pemakaian disk memakai WARN 80 dan CRIT 95. Nilai yang sama
dengan batas sudah masuk status tersebut. Gunakan **Gunakan agen** untuk
menghapus aturan lokal. Evaluasi dimulai pada laporan langsung berikutnya.

Aturan berlaku untuk satu kombinasi site, host, layanan dan satuan. Jika satuan
berubah, server memakai aturan agen. Nilai kosong tetap UNKNOWN. Endpoint admin
POST /api/checks/{id}/rule menerima unit, revision dari rule_revision, warn dan
crit. Kirim kedua ambang null untuk reset. Revisi kedaluwarsa menghasilkan HTTP 409.

**Notifikasi** menampilkan 50 perubahan status terbaru lintas site, mendahulukan
yang belum dibaca. Perubahan menuju OK juga tercatat. Menandai dibaca berlaku
untuk seluruh pengguna dashboard dan tidak mengubah ACK. Retensi 30 hari.
GET /api/notifications dan POST /api/notifications/{id}/read menggunakan
ADMIN_TOKEN. Versi ini tidak mengirim email, webhook atau pesan eksternal.

## v0.6.0 · Agent Bakery dan plugin metrik

Di **Hosts**, buka host aktif lalu **Agent Bakery**. Pilih interval push 5–120
detik, isi daftar nama plugin bila diperlukan, dan unduh profil JSON. API admin
POST /api/hosts/{id}/profile menerima revision host saat ini, interval dan plugins.
Unduhan berisi identitas, mode, interval, revisi dan pilihan plugin untuk Linux
atau Windows. Gunakan executable yang dibangun dari repo ini secara terpisah.
Alamat, jalur lokal dan token tetap disediakan operator di mesin tujuan.

Set AGENT_PROFILE ke file profil pada proses agen. Profil memakai protokol v2.
Jika SITE, MONITOR_HOST, AGENT_MODE, AGENT_PROTOCOL atau INTERVAL sudah diatur,
nilainya harus cocok. Unduh ulang profil setelah konfigurasi host berubah.
Agen memuatnya saat startup.

Plugin berupa data lokal. Tetapkan PLUGIN_DIR dan pilih maksimal 12 nama unik
dengan 1–32 karakter a–z, angka, tanda hubung atau garis bawah. Sebagai contoh,
untuk nama queue, produsen metrik lokal memperbarui metric-queue.json dengan
mengganti file secara atomik. Contoh isi berikut menunjukkan antrean 93% penuh.

```json
{"id":"plugin.queue","unit":"percent","value":93,"limits":{"warn":80,"crit":95}}
```

Hanya berkas biasa maksimal 4096 byte yang berumur hingga 180 detik diterima.
Nama metrik wajib plugin.<nama>. File hilang, rusak, kedaluwarsa atau melampaui
batas laporan menghasilkan inventaris parsial. Layanan lainnya tetap dikirim.
Terima layanan baru lewat Service discovery. Tidak ada eksekusi skrip dari server.
Uji profil secara lokal melalui agent --print-report sebelum mengaktifkan push.

## v0.7.0 · Distributed monitoring

Worker mandiri dapat mengumpulkan laporan pull dari site yang berbeda ke satu
PostgreSQL. Semua proses harus memakai schema dan versi server yang sama.
Mode bawaan embedded tetap menjalankan API, penjadwal, dan retensi dalam satu
proses. Gunakan **Hosts → Poll workers** atau GET /api/workers dengan ADMIN_TOKEN
untuk melihat heartbeat, daftar site dan jumlah polling terjadwal berhasil/gagal.

Untuk uji Compose dengan agen pull-demo dan satu worker terpisah, gunakan token
pull yang dikonfigurasi sebelumnya lalu jalankan berikut ini di jaringan lab.

```sh
export POLL_ROLE=central WORKER_ID=poller-lab
export PULL_TARGETS=lab/pull-demo=pull-demo:9876
export WORKER_TARGETS="$PULL_TARGETS"
docker compose --profile pull-demo --profile distributed up -d --build --wait
```

Tambahkan host lab/pull-demo melalui Hosts dengan mode Pull. Poll otomatis
pertama dimulai setelah sekitar 60 detik. Server central tetap membutuhkan
daftar target untuk validasi dan akses langsung untuk tombol Pull now.
Untuk worker di mesin terpisah, jalankan binary server dengan POLL_ROLE=worker,
WORKER_ID unik, DATABASE_URL, PULL_TOKEN dan PULL_TARGETS khusus worker tersebut.
Worker tidak membuka port HTTP dan tidak memerlukan token admin atau push.
Jalankan central terlebih dahulu agar migrasi selesai. Gunakan jaringan privat
atau tunnel terenkripsi untuk koneksi ke database serta agen. Implementasi ini
bergantung pada database bersama dan belum mendukung site terputus secara mandiri.

PostgreSQL membagi pekerjaan maksimal 32 host sekaligus dengan SKIP LOCKED
dan menetapkan waktu polling berikutnya secara atomik. Worker dengan target
tumpang tindih dapat mengambil alih pada siklus berikutnya. Permintaan manual
tetap terpisah. Heartbeat yang lebih tua dari 45 detik ditampilkan offline.

## v0.8.0 · Laporan, inventaris dan BI per site

Pilih site pada dashboard, lalu **Laporan**. Status site mengikuti kondisi
terburuk host aktif dengan prioritas CRIT, UNKNOWN, WARN, OK. Host yang belum
melapor, lewat 180 detik atau tanpa layanan aktif berstatus UNKNOWN. Host
paused dan archived tetap ada di inventaris tanpa memengaruhi status site.

GET /api/reports?site=lab&page=0 memakai ADMIN_TOKEN dan mengembalikan hingga
100 host per halaman. Kosongkan site untuk semua lokasi. **Ekspor semua CSV**
mengambil semua halaman pada site pilihan. Data dapat berubah selama ekspor.

OK 24 jam adalah persentase sampel langsung bernilai numerik dengan status OK
dari seluruh sampel yang dinilai selama 24 jam terakhir. Sampel sebelum migrasi,
replay, nilai kosong dan waktu tanpa data tidak masuk hitungan. Kolom ini bukan
ukuran uptime atau SLA. Jika tidak ada sampel, hasilnya kosong.

## v0.9.0 · Ketersediaan server aplikasi

Untuk dua replika aplikasi dan satu gateway pada host Docker yang sama gunakan
overlay berikut. Siapkan .env seperti pada instalasi biasa.

```sh
docker compose -f compose.yaml -f compose.ha.yaml up -d --build --wait
curl -fsS http://127.0.0.1:8081/healthz
```

Arahkan klien ke port gateway HA_PORT (default 8081). Port 8080 langsung ke
server pertama tetap tersedia untuk diagnosis. HAProxy memeriksa /healthz
dan mengeluarkan replika setelah dua kegagalan. Permintaan yang sedang berjalan
bisa gagal selama transisi. Aktifkan BUFFER_DIR di agen untuk pemulihan push.

Kedua server memakai database yang sama. Migrasi diserialkan melalui advisory
lock transaksi. Satu koneksi memegang lock pemeliharaan selama proses hidup.
Replika lain mencoba mengambil alih setiap lima detik. Koneksi ingest terpisah
memakai prepared statements. DB_WRITERS 1–16 (default 4) menentukan jumlahnya
per proses. Hitung juga dua koneksi per server untuk API dan pemeliharaan,
serta satu koneksi per worker di luar writer. Sesuaikan batas koneksi PostgreSQL.

Ini menyediakan failover proses aplikasi. Mesin Docker, gateway dan PostgreSQL
tetap masing-masing satu titik kegagalan. Uji dua proses dengan
`cargo build --locked` lalu `sh scripts/test-ha.sh` pada host Linux non-root
dengan PostgreSQL 16 di PATH. Gunakan port kosong 55645, 18081 dan 18082.
Untuk menghentikan stack tanpa menghapus volume, jalankan
`docker compose -f compose.yaml -f compose.ha.yaml down`.

## v1.0.0 · Benchmark sintetis 10.000 host

Jalankan pada mesin uji Linux terisolasi sebagai pengguna non-root dengan
Python 3.10+, Rust 1.88 dan utilitas PostgreSQL 16 (termasuk initdb, pg_ctl
dan psql) di PATH. Jalankan dari root proyek.

```sh
cargo build --release --locked --bin server
python3 scripts/benchmark.py
```

Skrip membuat klaster PostgreSQL sementara dan server release khusus di
127.0.0.1 dengan port dan kredensial acak. Skrip mengabaikan konfigurasi
deployment, menghentikan proses dan membuang data uji setelah selesai.
Sebanyak 16 klien HTTP mengirim data untuk 10 site melalui empat koneksi
penulis. Putaran penemuan mencatat tiga layanan inti per host. Skrip mengaktifkan
17 layanan tambahan per host lewat SQL sebagai persiapan data uji. Dua putaran
berikutnya masing-masing mengukur 200.000 sampel. Waktu putaran mencakup
pembuatan payload dan pengiriman. Latensi dihitung sejak permintaan dikirim
hingga respons selesai dibaca. Skrip berhenti dengan kegagalan bila respons
tidak sesuai, jumlah layanan per host atau sampel per layanan meleset, atau
total dashboard dan laporan salah.

Hasil satu pengujian lokal dengan PostgreSQL 16.2 dan 9 CPU logis tersedia

| Putaran | HTTP 204 | Detik | Laporan/detik | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Penemuan | 10.000 | 2,728 | 3.665,77 | 3,51 | 10,13 | 15,82 |
| Aktif 1 | 10.000 | 3,080 | 3.247,14 | 3,66 | 9,41 | 43,95 |
| Aktif 2 | 10.000 | 2,810 | 3.558,32 | 3,35 | 8,72 | 37,17 |

Verifikasi akhir menemukan 430.000 sampel. Halaman pertama dashboard
melaporkan 200.000 layanan dalam 470 ms dan laporan mencakup 10.000 host
dalam 131 ms. Ini uji singkat push HTTP lokal. Uji ini belum mengukur
10.000 koneksi serentak, operasi 24 jam, efek retensi, TLS, latensi WAN,
atau failover selama beban puncak. Ukur ulang di perangkat tujuan sebelum
menetapkan kapasitas produksi.

## v1.1.0 · Hak akses dashboard dan API

Gunakan satu token berbeda per peran untuk instalasi lab. Instalasi lama
tetap berjalan dengan ADMIN_TOKEN. Jika ingin mengaktifkan peran tambahan,
buat nilai terpisah dengan `openssl rand -hex 32` untuk setiap variabel
opsional di .env privat. Jangan masukkan .env ke Git. Terapkan ulang
Compose pada seluruh replika. Gunakan jaringan privat dan TLS di proxy.

| Variabel | Izin |
| --- | --- |
| VIEWER_TOKEN | Baca dashboard, detail, inventaris, worker, notifikasi dan laporan semua site |
| OPERATOR_TOKEN | Semua izin Viewer, ACK, tandai dibaca dan jalankan pull manual |
| ADMIN_TOKEN | Semua izin Operator, ubah host, discovery, aturan dan profil Bakery |

Pengaturan kosong menonaktifkan peran opsional. API mengembalikan 401
untuk token tidak dikenal dan 403 untuk peran dengan izin kurang.
Token agen tetap terpisah. Hak akses ini global dan belum membedakan
pengguna individual atau membatasi akses per site.

## Target pengembangan v2.0.0

- v1.2 · Identitas pengguna, audit perubahan dan integrasi direktori LDAP.
- v1.3 · Antrean notifikasi eksternal dengan pengujian penerima lokal.
- v1.4 · Pemantauan SNMP untuk perangkat terdaftar di lab.
- v1.5 · Paket agen per platform tanpa menyimpan rahasia di repositori.
- v1.6 · Dashboard responsif, tampilan masalah dan laporan SLA.
- v1.7 · Replikasi dan pengujian failover database.
- v1.8 · Validasi agen lintas platform dan pemulihan saat koneksi terputus.
- v1.9 · Uji ketahanan sintetis 24 jam di lingkungan terisolasi.
- v2.0 · Uji upgrade dari v1, regresi Docker, dokumentasi dan stabilisasi.

## v1.2.0 · Identitas LDAP dan audit

LDAP opsional. Untuk instalasi lama, biarkan LDAP_URL kosong dan gunakan
token v1.1 seperti biasa. Aktifkan hanya di belakang HTTPS dan batasi
akses langsung ke port HTTP. Browser menampilkan opsi LDAP pada HTTPS
dan loopback. Contoh konfigurasi ilustratif untuk direktori berbasis uid

```dotenv
LDAP_URL=ldaps://directory.example.invalid:636
LDAP_BASE_DN=ou=people,dc=example,dc=invalid
LDAP_ROLES=andi=viewer,budi=operator,citra=admin
```

Server memeriksa daftar pengguna lokal sebelum melakukan simple bind melalui
LDAPS dengan DN `uid=<nama huruf kecil>,<LDAP_BASE_DN>`. Sertifikat
direktori harus dipercaya oleh sistem dalam container. Nama pengguna hanya
menerima huruf ASCII, digit, titik, garis bawah dan tanda hubung. Tidak ada
pencarian grup otomatis. Terapkan pemetaan yang sama pada semua replika.
Jika berpindah direktori, hentikan semua replika dan kosongkan
directory_sessions pada saat migrasi agar sesi lama tidak dapat digunakan.

POST /api/login menerima JSON dengan username dan password. Sesi berlaku
30 menit. Browser menyimpan token di memori dan PostgreSQL menyimpan digest.
POST /api/logout membatalkan sesi itu. Memuat ulang halaman hanya menghapus
token dari memori browser. Batasi frekuensi login di proxy HTTPS.
Server membatasi delapan bind bersamaan per replika dengan batas enam detik.

Admin dapat membuka **Audit** atau GET /api/audit untuk 100 aksi terakhir.
Audit menyimpan waktu, aktor, peran, jalur POST pengelolaan dan hasil HTTP.
Status kosong berarti hasil belum tercatat. Catatan awal dibuat sebelum
perubahan dilakukan. Isi formulir, parameter kueri dan token tidak disimpan.
Token bersama mengidentifikasi peran saja. Audit mencakup POST dashboard
terautentikasi termasuk logout dan penolakan izin, di luar login dan aliran
data agen. Retensi audit 90 hari.

Setelah `cargo build --locked`, jalankan `python3 scripts/test-directory.py`
sebagai pengguna non-root di Linux dengan OpenSSL dan PostgreSQL 16 di PATH.
Uji memakai direktori LDAPS simulasi, sertifikat sementara, serta PostgreSQL
lokal terpisah. Port loopback 18084 dan 55646 harus kosong.

## v1.3.0 · Antrean notifikasi webhook

Pengiriman keluar nonaktif secara bawaan. Untuk mengaktifkannya, atur
WEBHOOK_ID dengan nama tujuan unik dan WEBHOOK_URL dengan URL HTTPS
penerima yang dikelola sendiri pada semua replika. Gunakan endpoint
tanpa kredensial, parameter kueri atau rahasia di URL. Penerima harus
memiliki pembatasan akses jaringan sendiri. Dukungan HTTP tanpa TLS hanya
untuk simulasi pada 127.0.0.1. Curl harus tersedia di PATH server Linux
dan sudah disertakan di Docker. Pengiriman langsung tidak mengikuti
redirect atau proxy. Jangan arahkan konfigurasi pengujian ke penerima nyata.

Perubahan status yang menghasilkan notifikasi baru juga masuk antrean
PostgreSQL dalam transaksi yang sama. Pesan JSON memuat id, time, site,
host, service, previous dan state. Penerima harus menyimpan Idempotency-Key
agar pengiriman ulang tidak menyebabkan aksi berulang. Respons 2xx menandai
sukses. Maksimal lima percobaan dengan jeda 2, 4, 8 dan 16 detik. Klaim
kedaluwarsa setelah 30 detik jika proses berhenti. Pengiriman dapat tiba
di luar urutan. Gunakan time dan id untuk mengurutkan peristiwa.

GET /api/delivery khusus Admin menunjukkan channel, pending, sent dan
failed untuk tujuan aktif. Retensi mengikuti notifikasi selama 30 hari.
Gunakan ID baru bila mengganti tujuan supaya antrean lama tidak diteruskan.
Hapus kedua pengaturan dan mulai ulang semua replika untuk menonaktifkan.
Mengaktifkan kembali ID yang sama akan melanjutkan antrean tersisa.

Uji dengan `python3 scripts/test-delivery.py` setelah build debug. Skrip
memerlukan PostgreSQL 16, Python dan curl serta port loopback 55647 dan
18085. Penerima simulasi memakai port acak lokal. Tidak ada integrasi
langsung dengan penyedia email atau aplikasi pesan.

## v1.4.0 · Uptime perangkat lab melalui SNMPv3

Server Linux dan worker mendukung satu pembacaan sysUpTime per perangkat
terdaftar. Gunakan hanya pada perangkat lab yang dikelola sendiri. Target
harus berupa alamat IPv4 privat atau loopback beserta port UDP. Konfigurasi
menggunakan format `PULL_TARGETS=lab/device=snmpv3:127.0.0.1:21161`.
Contoh loopback menunjuk ke namespace jaringan proses pembaca. Untuk
worker terdistribusi, tetapkan juga WORKER_TARGETS sesuai penempatan site.
Agen HTTP yang sudah ada tetap memakai konfigurasi sebelumnya.

Sediakan konfigurasi Net-SNMP untuk akun baca terbatas dengan authPriv
di luar repo. Mount direktori privat secara read-only pada setiap pembaca
di /run/hwmonitoring/snmp. Untuk contoh di atas, lokasi berkas dalam
container adalah /run/hwmonitoring/snmp/lab/device/snmp.conf dan harus
bisa dibaca UID 10001. Pilih akun, algoritme dan parameter autentikasi
melalui konfigurasi Net-SNMP lokal. Jangan letakkan kredensial di URL,
environment Compose, source code atau argumen proses.

Tambahkan host lab/device sebagai pull dan jalankan Pull now. Terima
SNMP.Uptime melalui Discovery untuk mulai merekam sampel dalam detik.
Nilai menunjukkan waktu sejak subsistem manajemen SNMP dimulai dan
bisa kembali ke nol. Laporan parsial mempertahankan layanan lain.
Cakupan tahap ini hanya sysUpTime.0 tanpa penelusuran jaringan.

Uji lokal `sh scripts/test-snmp.sh` memerlukan build debug, OpenSSL,
PostgreSQL 16, snmpget dan snmpd di PATH. Semua proses uji menggunakan
loopback dengan port 55648, 18086 dan UDP 21161. Identitas simulasi
dibuat sementara dan dihapus setelah pengujian.

## v1.5.0 · Paket agen

Pada halaman Actions, pilih hasil sukses untuk commit main yang diinginkan.
Unduh artefak dari bagian Artifacts dan ekstrak ZIP luar GitHub.
Setiap artefak tersedia selama 14 hari dan berisi paket serta checksum SHA-256.
Periksa checksum sebelum instalasi. Jangan distribusikan berkas konfigurasi
host, token, sertifikat privat atau kunci bersama paket.

| Workflow | Artefak | Isi |
| --- | --- | --- |
| Rust and Compose | hwmonitoring-agent-linux | DEB amd64 untuk Ubuntu 24.04 dengan unit systemd |
| Windows agent | hwmonitoring-agent-windows | ZIP portabel x64 dengan executable, README dan lisensi |
| Android agent | hwmonitoring-agent-android | APK rilis ARM64 tanpa tanda tangan |

### Linux

Di direktori unduhan jalankan `sha256sum -c *.deb.sha256`, kemudian
`sudo apt install ./hwmonitoring-agent-1.9.0-linux-amd64.deb`.
Paket menempatkan biner di /usr/bin dan tidak menyalakan layanan otomatis.
Siapkan /etc/hwmonitoring/agent.env secara privat sesuai bagian agen Linux.
Jika pernah memasang unit secara manual, periksa lokasi executable di unit
/etc/systemd/system yang dapat mengesampingkan unit paket. Jalankan
`sudo systemctl daemon-reload` dan `sudo systemctl enable --now hwmonitoring-agent.service`
sesudah konfigurasi siap.

### Windows dan Android

Di PowerShell, cocokkan hasil `Get-FileHash -Algorithm SHA256` pada ZIP
dengan berkas .sha256. Ekstrak ZIP agen dan jalankan
`.\hwmonitoring-agent.exe --print-report` untuk pratinjau lokal.
Agen Windows berjalan sebagai aplikasi konsol. APK rilis perlu ditandatangani
secara privat sebelum dipasang. Untuk pengujian debug lokal lihat android/README.md.

### Build lokal

Gunakan Python 3.11 atau lebih baru. Dari root proyek jalankan
`cargo build --release --locked --bin agent` kemudian
`python3 scripts/package-agent.py linux` atau `python scripts/package-agent.py windows`
pada sistem masing-masing. Untuk Android, bangun JNI dan assembleRelease
sebelum menjalankan `python3 scripts/package-agent.py android`.
Hasil berada di target/packages. Uji desktop mengekstrak setiap paket
dan memeriksa laporan lokal JSON v2.

## v1.6.0 · Masalah dan laporan SLA per layanan

Tombol **Masalah** menampilkan layanan non-OK termasuk yang sudah diakui.
Angka tombol menghitung seluruh masalah di site pilihan sebelum pencarian teks.
Pada layar hingga 650 piksel, setiap layanan tampil sebagai kartu. Buka
**Details** atau **ACK** untuk melihat laporan 24 jam terakhir.

Respons `GET /api/checks/{id}` menyertakan `sla`. Setiap sampel berstatus
berlaku sampai sampel berikutnya atau maksimum 180 detik. Durasi dipotong
di batas jendela. OK dan WARN dianggap tersedia, CRIT dianggap gangguan.
UNKNOWN, jeda pemantauan, dan masa sebelum sampel pertama tidak dihitung
sebagai waktu terukur. Sampel replay tanpa status tidak mengubah garis waktu.
Ketersediaan adalah durasi tersedia dibagi durasi terukur, bernilai null
saat tidak ada pengukuran. Cakupan adalah durasi terukur dibagi 86.400 detik.
Periksa cakupan sebelum menyimpulkan kepatuhan terhadap target SLA.

## v1.7.0 · Replikasi dan failover PostgreSQL

Compose standar tetap menggunakan satu database lokal. Untuk klaster
PostgreSQL privat dengan replikasi fisik yang sudah dikelola terpisah,
siapkan konfigurasi biasa dan simpan `CLUSTER_DATABASE_URL` di lingkungan
lokal. Gunakan format `postgresql://USER:PASSWORD@db-a:5432,db-b:5432/rustmon`
dengan nilai yang di-encode sesuai URI. Gunakan jaringan terisolasi atau
terowongan terenkripsi karena koneksi aplikasi ke PostgreSQL memakai NoTls.
Jangan masukkan kredensial ke Git atau mencetak konfigurasi lengkap.

```sh
export COMPOSE_FILE=compose.yaml:compose.ha.yaml:compose.db-ha.yaml
docker compose config --quiet
docker compose up -d --build --wait
```

Gunakan Compose v2.24.4 atau lebih baru untuk overlay. Jangan aktifkan profil
`local-db` pada konfigurasi ini. Overlay mengalihkan kedua API dan poller,
tanpa menyalin data volume lokal. Gunakan klaster kosong khusus pengujian
atau pulihkan cadangan yang sudah diperiksa sebelum mengalihkan beban.

Setiap sesi memilih endpoint yang bisa ditulisi. Batas waktu koneksi standar
tiga detik per alamat. Saat tidak ada penulis, aplikasi mencoba lagi setelah
1, 2, 4, dan 8 detik. Putusnya sesi menghentikan proses agar Compose
membuka kembali semua sesi dan menyiapkan ulang kueri. Health check menolak
standby. Pengelola klaster bertanggung jawab mengisolasi primary lama sebelum
promosi, mencegah dua penulis dan membangun kembali standby. Replikasi
asinkron berisiko kehilangan transaksi yang belum tersalin.

Uji terisolasi dengan PostgreSQL 16, OpenSSL, curl dan Rust tersedia di PATH.
Jalankan sebagai pengguna biasa, tanpa mengarahkan koneksi ke produksi.

```sh
cargo build --locked
sh scripts/test-db-failover.sh
```

Uji memakai dua direktori sementara dan port loopback 55721, 55722, 18721.
Uji menunggu replay WAL sebelum menghentikan primary, menjalankan ulang
API, mempromosikan standby lalu memeriksa data lama dan pengiriman baru.
Ini menguji failover terencana dengan restart, tanpa menjamin nol kehilangan
data ketika primary gagal mendadak.

## v1.8.0 · Validasi agen dan pemulihan koneksi

Setelah `cargo build --locked`, jalankan `python scripts/test-agent-recovery.py`
di Windows atau `python3 scripts/test-agent-recovery.py` di Linux. Penerima
lokal sementara mengembalikan HTTP 503 untuk laporan pertama dan pengiriman
ulang pertama. Uji memastikan proses baru dapat mengirim laporan terbaru,
memulihkan antrean JSON v1 dan v2 dengan waktu aslinya dan menghapus laporan
setelah diterima. Untuk penggunaan desktop aktifkan BUFFER_DIR secara eksplisit.

Pada Android, aplikasi menyimpan maksimal 120 laporan di memori selama
aktivitas berlangsung dan mencoba mengirim ulang setelah koneksi pulih.
Lihat android/README.md untuk batasan. Actions menguji logika antrean di JVM,
format metrik di Rust, dan pengemasan JNI ARM64. Pengujian perangkat fisik
tetap diperlukan sebelum penerapan di lapangan.

## v1.9.0 · Uji ketahanan terisolasi

Gunakan mesin uji Linux tanpa beban produksi, pengguna biasa, Rust 1.88,
Python 3, dan PostgreSQL 16 (termasuk initdb, pg_ctl, psql di PATH).
Sediakan ruang kosong untuk 21,6 juta sampel, indeks dan WAL. Jalankan
satu proses saja dan jangan menangguhkan mesin selama pengujian.

```sh
cargo build --locked --release --bin server
python3 scripts/endurance.py smoke
python3 scripts/endurance.py 24h > target/endurance-24h.jsonl
```

Mode smoke di CI hanya menguji 100 host selama 12 detik. Mode 24h memakai
10.000 host sintetis, tiga metrik inti per host dan 720 putaran per 120
detik (7.200.000 laporan). Setiap putaran mengirim 100 kelompok secara
bertahap. Database sementara dan server hanya mendengarkan di loopback,
tanpa tujuan jaringan dari konfigurasi pengguna.

Tiap putaran memeriksa status HTTP, inventaris, kesegaran layanan,
jumlah hasil dashboard dan sisa ruang disk. JSONL merekam p95, latensi
maksimum serta ukuran database. Hanya proses dengan kode keluar 0,
baris akhir `event=passed`, `mode=24h` dan durasi minimal 86.400 detik
yang memenuhi uji penuh. Jika terputus, ulangi dari awal. Jangan menjumlahkan
beberapa sesi singkat atau menyamakan hasil smoke dengan uji sehari penuh.

## Persiapan upgrade dari v1 dan verifikasi

1. Gunakan salinan lab terisolasi. Catat revisi aplikasi awal, versi
   PostgreSQL, konfigurasi dan volume yang dipakai. Hentikan penulisan di
   lab saat mengambil cadangan konsisten. Simpan konfigurasi dan cadangan
   secara privat di luar repositori.
2. Uji pemulihan cadangan ke database kosong terpisah dengan versi PostgreSQL
   yang sama. Matikan pengiriman webhook, LDAP, poller dan target SNMP pada
   salinan uji. Jangan jalankan dua versi penulis pada database yang sama.
3. Jalankan satu server kandidat terhadap salinan tersebut, periksa health,
   inventaris, histori, ACK, aturan, dan data agen uji v1/v2. Jalankan ulang
   dan cek bahwa data tetap sama. Baru setelah itu uji replika serta gateway.
4. Bila validasi gagal, hentikan kandidat. Pulihkan cadangan sebelum migrasi
   ke database terpisah dan hubungkan kembali versi lama di lab. Jangan
   mengandalkan downgrade skema otomatis atau menghapus volume lama.

Untuk regresi sintetis, gunakan checkout dengan riwayat lengkap serta
prasyarat PostgreSQL yang sama dengan benchmark. Uji memuat skema asli v1.0
dari commit 9a8b276, membuat data buatan, lalu menjalankan server kandidat
dua kali. Uji ini tidak memuat dump pengguna.

```sh
cargo build --release --locked --bin server
python3 scripts/test-upgrade.py
python3 tests/endurance-evidence.py
```

Periksa log asli uji ketahanan yang sudah berakhir sukses dengan
`python3 scripts/verify-endurance.py target/endurance-24h.jsonl`.
Pemeriksa memvalidasi urutan, durasi, jumlah dan batas waktu setiap putaran.
Pengujian parser memakai data buatan dan tidak membuktikan kelulusan 24 jam.
