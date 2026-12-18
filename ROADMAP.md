# AntiHWmonitoring Rust: Roadmap final Upgrade 1

15 Desember 2026 | Acuan pengembangan v3.0 sampai v10.0 | Status: perencanaan

**Checkmk Ultimate menjadi acuan utama fitur dan pengalaman pengguna AntiHWmonitoring Rust.** Checkmk Community (Raw) dipakai di produksi saat ini karena gratis, sehingga rekaman penggunaan Raw menjadi acuan kebiasaan operator dan kompatibilitas migrasi. Target akhirnya adalah aplikasi mandiri berbahasa Rust yang dapat dijalankan tanpa langganan Checkmk Ultimate.

Keputusan operasional adalah menjalankan AntiHWmonitoring berdampingan dengan Checkmk produksi. Sasaran kapasitas akhir adalah satu server yang sanggup memantau **10.000 host aktif**, dengan alur kerja yang familiar bagi operator Checkmk, modul AddOn (`cmk-noc` dan `cmk-exporter`) berjalan native di dalam biner `server`, serta paket agen yang dapat dipasang seperti aplikasi biasa di Windows, Linux, dan Android. Kapasitas 10.000 host belum terbukti pada mesin OpenMediaVault (OMV) saat ini.

**Pekerjaan pertama** adalah menyusun matriks verifikasi baseline `v2.1.0` dan simulator sintetis 68 host / 1.515 layanan di lingkungan lab terpisah, lalu membangun kerangka UI `v3.1` serta alur `All Hosts -> Services of Host -> Detail Service`. Tidak ada perubahan produksi yang diotorisasi oleh dokumen ini.

## 1. Ringkasan kebutuhan dan batas pekerjaan

- Rancang antarmuka berorientasi Checkmk Ultimate dengan tabel padat, navigasi cepat, dashboard per peran, dan penelusuran dari aplikasi ke host serta metrik. Pisahkan secara jelas fitur yang sudah teruji di `v2.1.0`, yang baru sebagian, dan yang masih direncanakan. Kesetaraan penuh dengan Ultimate belum terbukti.
- Server dan mesin pemantauan dibangun penuh dalam Rust. Modul **NOC Command Center** (`/noc`) dan **Historical Excel Exporter** (`/export`) sudah berjalan native dalam satu biner `server` di `v2.1.0` tanpa container AddOn terpisah, namun tetap wajib diverifikasi penuh terhadap acuan `AddOn-cmk-Rust` pada skala lebih besar.
- Pertahankan kompatibilitas agen AntiHWmonitoring, tingkatkan paket distribusi agen agar dapat dipasang layaknya aplikasi biasa (Windows `.msi` dengan Windows Service SCM, Linux `.deb` dan `.rpm` dengan `postinst`/`prerm`, serta Android signed `.apk` mengikuti pola `cmkagent-rust`), dan uji kompatibilitas agen Checkmk yang sudah terpasang sebelum meminta penggantian.
- Ubuntu Server dan OpenMediaVault (OMV) menjadi target instalasi Docker Compose. `README.md` harus selalu mutakhir mencakup instalasi dari nol, verifikasi data pertama, pembaruan tanpa kehilangan volume PostgreSQL, pencadangan, dan pemulihan.
- Prioritas operasional adalah menjaga layanan produksi tetap stabil. Pengujian beban wajib memakai simulator di mesin terpisah karena port berbeda pada mesin OMV yang sama tetap berbagi CPU, RAM, dan disk.

### Prioritas Ultimate dan syarat penerimaan

Mengacu pada perbandingan edisi resmi Checkmk (`https://checkmk.com/pricing`), Ultimate mencakup kemampuan Pro ditambah pemantauan lintas lapisan, integrasi cloud lanjutan, distribusi massal, dan pelaporan kepatuhan. Tabel berikut menerjemahkan arah tersebut ke tahapan AntiHWmonitoring.

| Tahap | Kemampuan yang dituju | Uji penerimaan tambahan |
|---|---|---|
| v3.1 sampai v4.0 | Dashboard per peran dan analisis lintas layanan | Operator menelusuri masalah dari ringkasan hingga grafik tanpa kehilangan filter. Pengguna hanya melihat objek sesuai izin (Viewer, Operator, Admin). |
| v5.0 sampai v6.0 | Distribusi agen native dan konfigurasi massal | Instalasi klik-jadi (`.msi`, `.deb`/`.rpm`, signed `.apk`) serta simulasi pembaruan per kelompok; hentikan saat ambang gagal tercapai dan pulihkan versi sebelumnya. Catat hasil per host. |
| v6.0 sampai v7.0 | Korelasi infrastruktur, aplikasi, dan cloud | Hubungkan metrik OpenTelemetry atau Prometheus dengan layanan dan host. Uji satu integrasi cloud di lab dan pastikan sinkronisasi inventaris tidak menggandakan objek. |
| v7.0 sampai v8.0 | Pelaporan kepatuhan, SLA, dan audit | Telusuri perubahan konfigurasi per pelaku dan waktu lewat `access_audit`. Cocokkan laporan terjadwal dengan data sumber dan batas akses peran. |
| v9.0 sampai v10.0 | Validasi biaya setiap modul | Ulangi benchmark dengan modul lanjutan aktif dan nonaktif. Publikasikan profil fitur yang benar-benar lulus pada 10.000 host. |

Dahulukan pengelolaan massal, installer agen native, dan dashboard untuk operasi 10.000 host. Integrasi cloud bersifat opsional agar instalasi lokal (on-premise) tidak wajib mengaktifkannya.

## 2. Titik awal proyek (baseline AntiHWmonitoring v2.1.0)

Berbeda dari cabang pembanding `HWMonitoring`, repo `AntiHWmonitoring` sudah memasuki rilis `v2.1.0` (`main` commit `5c1beff`, skema PostgreSQL revisi `15`) dan sudah aktif di OMV pada port `8082`.

| Acuan | Kondisi aktual dan konsekuensi |
|---|---|
| `AntiHWmonitoring` (`main`, `v2.1.0`, commit `5c1beff`) | Terpasang di OMV port `8082` (PostgreSQL 16 + Axum + Tokio + collector). Sudah memuat hardening `BIND_IP`, pool terpisah `DB_WRITERS`/`DB_READERS`, `HOST_TOKENS`, proteksi CSV formula injection, audit log `DELETE`, dan panduan Ubuntu/OMV di `README.md`. |
| Modul native NOC (`src/noc.rs`, `web/noc.html`) | Sudah tersedia di `v2.1.0`: klasifikasi `INFRA` 24x7 vs `ENDPOINT`, Cardbook PIC/IT Ops/Supervisor, ACK, tema Standar/Dark/Wallboard, jadwal WIB/WITA/WIT, HA leader lock `pg_try_advisory_lock(78462003)`, dan notifikasi SMTP/Telegram/WhatsApp via `curl`. Masih perlu uji pembanding menyeluruh dan uji skala. |
| Modul native Excel Exporter (`src/exporter.rs`, `src/xlsx.rs`, `web/export.html`) | Sudah tersedia di `v2.1.0`: generator `.xlsx` murni Rust (nol crate baru) dengan multi-sheet dan grafik native DrawingML, 14 preset rentang waktu (5 menit sampai 4 tahun), retensi `SAMPLES_RETENTION_DAYS` (`1..=1465`), dan grafik perbandingan `<canvas>`. Masih perlu uji konsistensi nilai terhadap detail layanan dan beban ekspor serentak. |
| `AddOn-cmk-Rust` | Acuan pembanding fungsi untuk NOC dan Exporter. Setiap selisih fitur, izin, dan hasil ekspor dicatat sebelum menyatakan integrasi selesai 100%. |
| `cmkagent-rust` | Acuan pola paket instalasi agen native: Windows `.msi` (WiX + Windows Service SCM + static CRT), Linux `.deb`/`.rpm` dengan `postinst`/`prerm`, dan Android signed `.apk`. |
| `HWMonitoring` (`v2.3.0`, port `8083`) | Berjalan berdampingan di OMV sebagai pembanding referensi. Pembaruan di `AntiHWmonitoring` dikelola mandiri tanpa mengubah instalasi port `8083`. |

### Matriks status fitur saat ini (baseline v2.1.0)

| Domain fitur | Status saat rilis v10.0.0 | Keterangan |
|---|---|---|
| Core API Axum + PostgreSQL 16 + RBAC token + LDAP | Teruji CI | Migrasi idempoten dari revisi 9 sampai 20 ke revisi 21. |
| Auto-update GHCR nol-kompilasi + backup/restore PostgreSQL | Tersedia di v4.0.0 sampai v6.0.0 | `.github/workflows/ghcr.yml`, `compose.ghcr.yaml`, `scripts/auto-update.sh`, dan `scripts/restore-backup.sh`. |
| NOC Command Center & Excel `.xlsx` Exporter native (`v8.0.0`) | Teruji paritas menyeluruh (`verify-addon-parity.py`) | Berjalan native di `/noc` dan `/export` (16 kapabilitas terverifikasi di `src/parity.rs`, nol container AddOn terpisah). |
| Antarmuka Checkmk Ultimate (`All Hosts -> Services of Host -> Detail & Grafik` multi-rentang, HW/SW tree, Saved Views) | Tersedia & teruji DOM | Diimplementasikan pada `web/index.html` dan `src/ultimate.rs`. |
| Setup workflows (`Pending changes`, `SNMP rules`, `Service Discovery`, dan uji `Checkmk compat`) | Tersedia & teruji smoke (v5.0.0) | Skema revisi 18 (`src/migration_18.sql`), `/api/ultimate/changes*`, `/api/ultimate/snmp-rules*`, `/api/ultimate/hosts/{id}/discover`, `/api/ultimate/checkmk/test`. |
| Mesin scheduler Rust 5.000 host, retry backoff eksponensial & pemulihan otomatis | Tersedia & teruji unit + smoke (v6.0.0) | `src/scheduler.rs`, `src/migration_19.sql`, `src/claim.sql`, `GET /api/ultimate/scheduler`, dan `--scheduler-5000`. |
| Pemisahan state Host (`UP`/`DOWN`/`UNREACHABLE`) vs Service (`OK`/`WARN`/`CRIT`/`UNKNOWN`) + `SOFT`/`HARD` + downtime + ACK expiry | Teruji smoke | Skema revisi 16 sampai 19, `src/report.sql`, dan maintenance leader loop. |
| Kampanye rollout bertahap + rollback otomatis + audit kepatuhan & telemetri storage | Tersedia & teruji smoke | Endpoint `/api/ultimate/rollouts*`, `/api/ultimate/storage`, `/api/ultimate/compliance`. |
| Batch ingest + adaptor Checkmk Raw, Prometheus, dan OTLP cloud | Tersedia & teruji unit + smoke | `src/compat.rs`, `/api/ingest/batch`, `cmk:IP:PORT`, `/api/ingest/prometheus`, `/api/ingest/otel`. |
| Installer agen native (`.msi` GUI+Silent, `.deb`/`.rpm` `postinst`, signed `.apk`) | Tersedia di workflow rilis v6.0.0 | `src/bin/win_service.rs`, `hwmonitoring-agent.wxs`, `scripts/package-agent.py`, dan `.github/workflows/release.yml`. |
| Rollup multi-tier (`5m`/`1h`/`1d`), kebijakan retensi BRIN & SLA jangka panjang (`v7.0.0`) | Tersedia & teruji unit + smoke | `src/retention.rs`, `src/migration_20.sql`, `/api/ultimate/sla`, `/api/ultimate/retention`, dan seri `5m`/`4y`. |
| Uji kapasitas 10.000 host, biaya modul & batas hardware OMV (`v9.0.0`) | Model teruji unit; uji fisik 24h di lab | `src/capacity.rs`, `/api/ultimate/capacity`, `--batch` di `endurance.py`; klaim 10.000 host fisik tetap menuntut eksekusi 24h di lab terpisah. |
| Gerbang cutover produksi, otoritas notifikasi tunggal & preflight Ubuntu/OMV (`v10.0.0`) | Tersedia & teruji unit + smoke | `src/cutover.rs`, `src/migration_21.sql`, `/api/ultimate/cutover*`, `scripts/preflight-cutover.sh`, dan `PRD.md`. Eksekusi produksi tetap menunggu persetujuan pemilik server. |

## 3. Temuan produksi pada 15 Desember 2026

### Checkmk dan Livestatus

Site `cmk` menjalankan Checkmk Community `2.5.0p14` dan Nagios Core `3.5.1` di Docker pada OMV. Seluruh komponen dalam keluaran `omd status` berstatus `running` saat diperiksa.

| Objek | Total | Distribusi status |
|---|---:|---|
| Host | 68 | 24 UP, 44 DOWN, 0 UNREACHABLE |
| Layanan | 1.515 | 1.339 OK, 68 WARN, 98 CRIT, 10 UNKNOWN |

Rata-rata terdapat 22,28 layanan per host terdaftar. Penyebab 44 host `DOWN` belum diketahui; jadwal operasional dan waktu pemeriksaan terakhir perlu dicek sebelum menilainya sebagai gangguan aktif.

Dua direktori plugin lokal yang diperiksa kosong dan `mkp list` tidak menampilkan paket. Berkas `~/.profile` berukuran nol byte, `OMD_ROOT` kosong, dan `PATH` tidak memuat direktori site; penetapan variabel sementara membuat `cmk`, `nagios`, `lq`, dan `mkp` dapat dijalankan. Biarkan konfigurasi produksi tetap seperti sekarang.

### Mesin OMV dan penggunaan sumber daya

Perangkat keras OMV: Intel Core i3-7100 3,90 GHz (2 inti fisik, 4 thread), RAM 7,6 GiB (3,2 GiB tersedia), swap terpakai 291 MiB, SSD sistem tersisa 73 GiB, SSD kedua 119,2 GiB belum terpasang di `df`, dan HDD 916 GiB hampir kosong. Lokasi volume database perlu diverifikasi sebelum merencanakan retensi jangka panjang; jangan memformat atau memindahkan disk produksi.

| Aplikasi | Port web | CPU sesaat | RAM menurut Docker |
|---|---:|---:|---:|
| Checkmk Community | 8081 | 360,10% | 2,454 GiB |
| NOC Rust terpisah | 3010 | 0,00% | 9,65 MiB |
| HWMonitoring 2.3 beserta collector dan PostgreSQL | 8083 | 0,12% | 159,9 MiB |
| AntiHWmonitoring 2.1 beserta collector dan PostgreSQL | 8082 | 0,13% | 55,9 MiB |

Pada pukul 19.15, load average 1/5/15 menit mencapai 5,16 / 4,68 / 4,75 dengan lonjakan CPU sementara pada container Checkmk, sementara empat interval `vmstat` berikutnya menunjukkan 56 sampai 95% CPU menganggur tanpa antrean I/O atau perpindahan swap yang terukur.

**Kesimpulan pengukuran:** terdapat lonjakan CPU sesaat yang durasi serta penyebab pastinya belum diketahui. Jumlah host, fitur, dan beban antara Checkmk (`8081`), HWMonitoring (`8083`), dan AntiHWmonitoring (`8082`) belum setara, sehingga angka ini belum boleh dipakai untuk mengklaim penghematan Rust ataupun kapasitas maksimum.

## 4. Alur referensi dari rekaman operator

| Waktu | Hal yang harus dapat dilakukan operator |
|---|---|
| 00:00 sampai 00:06 | Melihat seluruh host beserta status dan jumlah layanan per tingkat keparahan, lalu membuka daftar layanan suatu host. |
| 00:06 sampai 00:26 | Membaca ringkasan layanan, usia data, waktu pemeriksaan terakhir, indikator performa, dan membuka pohon inventaris perangkat keras serta perangkat lunak. |
| 00:33 sampai 00:50 | Mencari menu Setup, membuka paket agen Linux/Windows, meninjau perubahan tertunda, aturan SNMP, dan navigasi Monitor. |
| 00:56 sampai 01:09 | Kembali ke daftar host, membuka layanan, dan membandingkan grafik suhu serta kecepatan kipas pada beberapa rentang waktu. |

Tata letak wajib mempertahankan sidebar kiri, panel kanan yang dapat disembunyikan, breadcrumb, tema gelap, filter, pilihan baris, dan aksi massal. Tampilkan teks status selain warna. Saat kembali dari halaman detail, pertahankan filter, urutan, dan posisi daftar. Pintasan ke **NOC** (`/noc`) dan **Excel** (`/export`) tetap tersedia dari bilah navigasi utama.

## 5. Roadmap final AntiHWmonitoring (v3.0 sampai v10.0)

Nomor versi menunjukkan urutan kerja yang diusulkan dari baseline `v2.1.0`. Lanjut ke tahap berikutnya hanya setelah bukti uji tahap berjalan dicatat. Fitur yang sudah ada di `v2.1.0` diverifikasi dan diperluas, bukan dibangun ulang.

| Versi | Ruang lingkup | Bukti minimum untuk menyatakan selesai |
|---|---|---|
| 3.0 | Baseline verifikasi v2.1.0, pemisahan state Host/Service, dan simulator lab | Migrasi skema 15 ke 16 di lab berjalan idempoten dua kali; pemulihan cadangan v2.1.0 terbukti; simulator 68 host dan 1.515 layanan sintetis sesuai distribusi Livestatus berjalan dan baseline CPU/RAM/latensi tercatat. |
| 3.1 | Kerangka UI Ultimate dan pengukuran awal | Sidebar kiri, panel kanan collapsible, breadcrumb, tema gelap, serta pintasan `/noc` dan `/export` berfungsi. Ukur ulang CPU/RAM/latensi pada 68 host dan 1.515 layanan sintetis. |
| 3.2 | Monitor, Setup, Customize, Search, dan dashboard per peran | Pencarian global membuka halaman sesuai izin RBAC. Widget dashboard menampilkan angka yang cocok persis dengan data sumber. |
| 3.3 | All Hosts dan Host Search | Jumlah status `UP`/`DOWN`/`UNREACHABLE` cocok dengan data uji. Pencarian, pengurutan, dan paginasi diproses di PostgreSQL sehingga browser hanya memuat baris yang tampil. |
| 3.4 | Services of Host dan Service Search | Klik angka `WARN` atau `CRIT` membuka daftar layanan terfilter. Tampilkan usia data, waktu cek terakhir, state `SOFT`/`HARD`, dan metrik ringkas. |
| 3.5 | Detail layanan dan grafik multi-rentang | Uji pergantian rentang waktu, satuan, zona waktu, celah data, dan pastikan nilai grafik identik dengan hasil ekspor `/export`. |
| 3.6 | Pohon inventaris perangkat keras dan perangkat lunak | Pohon inventaris HW/SW dapat ditelusuri per host. Data usang atau belum tersedia ditandai secara jelas. |
| 3.7 | Filter tersimpan, tampilan kustom, dan laporan | Filter dan posisi daftar bertahan setelah kembali dari halaman detail. Isi laporan mengikuti filter dan batas izin pengguna. |
| 3.8 | ACK, downtime, dan aksi massal | Pratinjau sasaran sebelum eksekusi, audit perubahan di `access_audit`, waktu kedaluwarsa otomatis, hasil per objek, dan proteksi anti aksi ganda saat pengulangan. |
| 3.9 | Optimasi database, cache, dan antrean penulisan | Pisahkan current state (cache terbatas + batch upsert) dari histori (batch insert). Ukur dampak batas koneksi dan uji pemulihan ketika PostgreSQL melambat. |
| 4.0 | Validasi alur operator skala menengah | Ulangi seluruh alur rekaman pada 1.000 host sintetis. Catat selisih tampilan, waktu respons p95, dan tingkat kesalahan status. |
| 5.0 | Setup, installer agen native (ala `cmkagent-rust`), aturan, SNMP, dan discovery | Rilis Windows `.msi` (WiX + Windows Service SCM + static CRT + wizard GUI & silent CLI), Linux `.deb`/`.rpm` dengan `postinst`/`prerm`, dan Android signed `.apk`. Uji tambah host, deteksi layanan, pratinjau perubahan, aktivasi, pembatalan, serta kompatibilitas agen Checkmk. |
| 6.0 | Mesin pemantauan Rust (scheduler & state machine) | Uji 5.000 host, timeout, retry, transisi `SOFT` ke `HARD`, host offline (`DOWN`/`UNREACHABLE`), dan pemulihan otomatis. Jalur inti berjalan mandiri tanpa ketergantungan Nagios. |
| 7.0 | Histori jangka panjang, SLA, partisi, dan retensi | Bandingkan tabel agregasi roll-up (5m/1h/1d) dengan data mentah. Ukur pertumbuhan disk dan waktu kueri. Tetapkan kebijakan retensi dan partisi waktu berdasarkan hasil ukur. |
| 8.0 | Verifikasi menyeluruh AddOn native (NOC dan Excel) | Bandingkan setiap fitur `/noc`, Cardbook, jadwal WIB/WITA/WIT, notifikasi, dan `/export` `.xlsx` terhadap `AddOn-cmk-Rust`. Uji tanpa proses AddOn terpisah di lab dan dokumentasikan setiap selisih. |
| 9.0 | Validasi kapasitas satu server (10.000 host / 24 jam) | Jalankan 10.000 host aktif selama 24 jam penuh (14,4 juta laporan). Publikasikan spesifikasi mesin, kehilangan data, keterlambatan, dan pemakaian sumber daya. Uji 20.000 host bersifat opsional. |
| 10.0 | Kesiapan produksi dan migrasi bertahap | Uji instalasi bersih dan upgrade mengikuti `README.md` di Ubuntu Server dan OMV. Latih prosedur pemulihan, siapkan perpindahan per kelompok, dan jalankan hanya setelah persetujuan pemilik server. |

High availability (`compose.ha.yaml` dan `compose.db-ha.yaml`) serta distributed poller tetap menjadi opsi lanjutan, namun hasil uji multi-server tidak menggantikan pembuktian kapasitas satu server pada tahap v9.0.

## 6. Arsitektur dan protokol kapasitas

Gunakan Rust/Tokio untuk penjadwalan pemeriksaan dengan batas konkurensi, Axum untuk API, dan PostgreSQL 16 sebagai penyimpanan awal. Ratakan jadwal sepanjang interval agar tidak terjadi lonjakan serentak, kumpulkan satu respons agen untuk seluruh layanan host, dan pisahkan pemeriksaan aktif (seperti SNMPv3) pada antrean kerja tersendiri.

Pisahkan penyimpanan status terkini dari histori metrik. Gunakan cache terbatas di memori, penulisan berkelompok (*batch*), agregasi roll-up berdasarkan umur data, dan pembaruan dashboard inkremental. Ukur biaya penyimpanan serta pemulihan PostgreSQL sebelum mempertimbangkan ekstensi atau basis data metrik tambahan.

| Skenario | Host | Layanan | Evaluasi per detik pada interval 60 detik |
|---|---:|---:|---:|
| Replika jumlah objek produksi | 68 | 1.515 | 25,25 |
| Proyeksi rasio produksi | 10.000 | sekitar 222.794 | 3.713 |
| Uji utama, 25 layanan per host | 10.000 | 250.000 | 4.167 |
| Uji kepadatan, 50 layanan per host | 10.000 | 500.000 | 8.333 |

Pada skenario utama dengan interval 60 detik, satu laporan per host menghasilkan sekitar 167 laporan per detik (14,4 juta laporan dan 360 juta evaluasi per hari). Uji lonjakan 10.000 laporan bersamaan secara terpisah dari beban merata.

### Protokol dan ambang penerimaan usulan

1. Jalankan simulator di luar mesin yang diukur. Naikkan beban bertahap dari 68 ke 100, 500, 1.000, 2.500, 5.000, lalu 10.000 host dengan server, PostgreSQL, dan dashboard pada satu mesin uji. Catat versi, CPU, RAM, disk, ukuran payload, jumlah metrik per layanan, dan jumlah operator aktif.
2. Uji skenario gangguan dengan data sintetis setara: host offline, respons lambat, laporan ganda, restart server, ekspor `.xlsx` bersamaan, dan pemulihan antrean offline agen. Ukur p95, puncak, dan rata-rata.
3. Pada uji normal 24 jam, cocokkan 14,4 juta ID laporan unik dengan data tersimpan. Targetkan nol kehilangan tanpa penjelasan, nol duplikasi hasil, tanpa kebocoran memori, dan tanpa antrean yang terus membesar.
4. Sasaran awal pada beban utama: CPU rata-rata mesin di bawah 70%, RAM proses server Rust di bawah 2 GiB, p95 API daftar di bawah 200 ms, dan p95 pembaruan dashboard di bawah 500 ms. Laporkan juga RAM total termasuk PostgreSQL, keterlambatan pemeriksaan, I/O, dan pertumbuhan disk.
5. Jika gagal, catat titik jenuh lalu ulangi tahap terakhir setelah perbaikan. Jangan mengklaim mesin OMV i3-7100 dengan 8 GB RAM mampu menangani 10.000 host sebelum ada hasil ukur yang membuktikannya.

Profil **Eco** (120 detik), **Balanced** (60 detik), dan **Performance** (60 detik dengan konkurensi terukur) dievaluasi di lab dan tidak diterapkan otomatis ke produksi.

## 7. Operasi berdampingan dan pemulihan

- **Kondisi sekarang:** pertahankan port `8081` (Checkmk), `3010` (NOC terpisah), `8082` (AntiHWmonitoring `v2.1.0`), dan `8083` (HWMonitoring `v2.3.0`) beserta seluruh datanya. Jangan melakukan restart, perubahan profil site, pengalihan agen, migrasi skema, atau uji beban di OMV produksi.
- **Lingkungan lab:** gunakan proyek Compose, volume PostgreSQL, dan data sintetis terpisah. Arahkan notifikasi SMTP/Telegram/WhatsApp ke penampung uji dan pastikan tidak ada pesan keluar ke penerima nyata. Latih pemulihan cadangan sebelum setiap uji upgrade.
- **Pilot setelah disetujui:** mulai dari kelompok kecil host. Checkmk tetap menjadi satu-satunya pengirim notifikasi resmi selama pilot. Hindari polling ganda sebelum dampaknya terukur, lalu bandingkan status, waktu deteksi, histori, dan hasil ekspor pada jam kerja maupun di luar jam kerja.
- **Kriteria hentikan pilot:** hentikan segera jika Checkmk melambat, pemeriksaan tertunda, muncul notifikasi ganda, atau data tidak konsisten. Isolasi jalur uji dan pertahankan Checkmk tetap aktif. Pemulihan AntiHWmonitoring memakai pasangan image dan cadangan PostgreSQL pra-upgrade yang sudah teruji.
- **Perpindahan bertahap:** hanya dilakukan setelah persetujuan pemilik server, per kelompok host, dengan satu pengirim notifikasi aktif, penanggung jawab jelas, masa observasi, dan batas pembatalan. Penghentian Checkmk adalah keputusan terpisah di akhir proses.

## 8. Status daftar kerja pengembang dan langkah berikutnya

- [x] Dokumentasikan baseline `AntiHWmonitoring v2.1.0` (`5c1beff`) dan matriks fitur terhadap Checkmk Ultimate, `AddOn-cmk-Rust`, serta installer agen `cmkagent-rust`.
- [x] Buat skrip simulator sintetis **68 host dan 1.515 layanan** sesuai distribusi Livestatus bagian 3 serta mode **1.000 host** (`scripts/simulate-production.py`, tanpa data produksi).
- [x] Rancang skema revisi 16 dan 17 (`src/migration_16.sql`, `src/migration_17.sql`) untuk pemisahan state Host/Service, `SOFT`/`HARD`, downtime, `samples_5m`/`samples_hourly`/`samples_daily`, dan kampanye rollout dengan rollback otomatis, serta uji upgrade dari `v1.0.0`, `v1.8.0`, `v2.1.0`, dan `v3.0.0`.
- [x] Bangun kerangka UI Checkmk Ultimate (`web/index.html`, `src/ultimate.rs`), adaptor Checkmk/Prometheus/OTel (`src/compat.rs`), installer agen native (`.msi`/`.deb`/`.rpm`/signed `.apk`), dan auto-update GHCR (`scripts/auto-update.sh`).
- [x] Tambahkan skrip verifikasi paritas AddOn (`scripts/verify-addon-parity.py`) dan pengukur biaya modul (`scripts/benchmark-modules.py`) serta mutakhirkan `README.md`.
- [x] Tuntaskan Setup workflows `v5.0.0`: skema revisi 18 (`src/migration_18.sql`), `Pending changes` (aktivasi & pembatalan), `SNMP rules`, `Service Discovery` per host (`monitored`/`undecided`/`vanished`), serta uji kompatibilitas parser agen Checkmk Raw (`POST /api/ultimate/checkmk/test`).
- [x] Bangun mesin scheduler & state machine Rust mandiri `v6.0.0`: `src/scheduler.rs`, migrasi revisi 19 (`consecutive_failures`, `last_poll_error`), retry backoff eksponensial + pemulihan otomatis, endpoint `/api/ultimate/scheduler`, dan simulator 5.000 host (`--scheduler-5000`).
- [x] Tuntaskan histori jangka panjang & kebijakan retensi `v7.0.0`: `src/retention.rs`, `src/migration_20.sql`, indeks BRIN rollup `5m`/`1h`/`1d`, `/api/ultimate/sla`, dan `/api/ultimate/retention`.
- [x] Tuntaskan verifikasi paritas penuh AddOn native `v8.0.0`: `src/parity.rs`, `/api/ultimate/addon-parity`, perluasan `scripts/verify-addon-parity.py` (`WIB`/`WITA`/`WIT`, CSV formula guard, 5 cakupan `.xlsx`), dan menu `#navAddonParity`.
- [x] Sediakan modul kapasitas 10.000 host & profil biaya modul `v9.0.0`: `src/capacity.rs`, `/api/ultimate/capacity`, opsi `--batch` di `scripts/endurance.py`, dan menu `#navCapacity`.
- [x] Tuntaskan kesiapan produksi & cutover `v10.0.0`: `src/cutover.rs`, `src/migration_21.sql`, `/api/ultimate/cutover*`, `scripts/preflight-cutover.sh`, `#navCutover`, dan dokumen penuh `PRD.md`.
- [x] Hadirkan pengalaman Checkmk Raw `v10.1.0`: login username/password lokal (`cmkadmin` PBKDF2 + cookie `HttpOnly`), CRUD **Users & passwords**, tampilan `All hosts` 8 kolom, `Services of host` 7 kolom + grafik inline + `Perf-O-Meter`, serta parser `<<<local>>>` + `checks.summary`.
- [x] Adopsi peningkatan referensi `HWMonitoring` `v10.2.0`: validasi `<<<local:cached(ts,ttl)>>>` dan `Hostname:`, discovery `Accept all` atomik, simulasi dan histori/restore ambang `rule_history`, pembatas `Semaphore` + transaksi `REPEATABLE READ READ ONLY` + jadwal harian `.xlsx`, pemisahan `UNKNOWN` vs `Gap` dan `host_observations`, serta editor widget per akun/site.
- [x] Penyelarasan rilis aktif ke `v0.3.1` (dengan `android/build.gradle` `versionCode 100301`), termasuk perbaikan batas waktu ekspor `.xlsx` (`bd70379`), kolektor Windows kaya (`076f1bb`), dan shell navigasi terpadu Dashboard / NOC / Excel Exporter (`cf3e9ee`).
- [ ] Eksekusi fisik 24 jam penuh (`scripts/endurance.py 24h`) di mesin lab terpisah serta perpindahan gelombang produksi sesuai persetujuan tertulis pemilik server.

**Data produksi yang masih perlu divalidasi di lab** meliputi interval polling aktual, ukuran respons agen per host, jumlah metrik per layanan, kebutuhan retensi riil, jumlah operator serentak, serta kompatibilitas plugin lokal. Pengembangan navigasi, tabel, dan state machine dapat langsung dimulai memakai data sintetis.

## 9. Lampiran sumber pemeriksaan Nagios Core

**Asal bukti:** output terminal dan tangkapan layar dari pemilik server pada 15 Desember 2026 mencakup program terpasang, status proses, dan ringkasan objek Livestatus. Kode sumber persis pembangun binary Nagios pada image tersebut, patch vendor, dan konfigurasi penjadwalan rinci belum diverifikasi.

### Jejak pemeriksaan

| Sumber | Hasil yang dapat dipastikan | Batas interpretasi |
|---|---|---|
| Docker (`docker ps -a`) | Container Checkmk memakai image `checkmk/check-mk-community:2.5.0p14`, berstatus `healthy` saat diperiksa. | Status container tidak menjamin seluruh pemeriksaan selesai tepat waktu. |
| OMD (`omd version`, `omd sites`, `omd status`) | Site `cmk` memakai `2.5.0p14.community`. Nagios, `agent-receiver`, `mkeventd`, `rrdcached`, `redis`, `npcd`, `automation-helper`, `ui-job-scheduler`, `apache`, dan `crontab` berstatus `running`. | Tiap proses punya beban sendiri; CPU container tidak bisa diatribusikan seluruhnya kepada Nagios. |
| Shell site (`command -v nagios`, `nagios --version`) | Program `/omd/sites/cmk/bin/nagios` melaporkan Nagios Core `3.5.1`, lisensi GPL, tanggal modifikasi 30 Agustus 2013. | Tanggal versi tidak menunjukkan tanggal instalasi atau daftar patch vendor. |
| Shell site (`cmk --version`) | Checkmk Community `2.5.0p14` (sebelumnya Raw). | Penomoran versi Checkmk dan Nagios terpisah. |
| Livestatus (`lq`) | 68 host dan 1.515 layanan dengan rincian di tabel bawah. | Pengamatan sesaat; tidak mengukur frekuensi cek atau kapasitas maksimum. |

### Cara membaca hasil Livestatus

Kueri memakai `GET hosts` dan `GET services` dengan `Stats: state >= 0` untuk total, diikuti baris `Stats` per kode status sesuai urutan permintaan.

| Tabel | Kode state menurut urutan kueri | Hasil asli | Pemeriksaan jumlah |
|---|---|---|---|
| `hosts` | `0` UP, `1` DOWN, `2` UNREACHABLE | `24;44;0` | 24 + 44 + 0 = 68 |
| `services` | `0` OK, `1` WARN, `2` CRIT, `3` UNKNOWN | `1339;68;98;10` | 1.339 + 68 + 98 + 10 = 1.515 |

### Penerapan pada mesin Rust AntiHWmonitoring

1. **Status dan antarmuka:** pisahkan enum status host dan layanan secara tegas di Rust dan PostgreSQL. Kode `2` berarti `UNREACHABLE` pada host dan `CRIT` pada layanan. Uji konsistensi angka di API, `All Hosts`, `/noc`, dan `/export` `.xlsx` memakai distribusi data sintetis di atas.
2. **Penjadwalan:** uji kegagalan sementara, pengulangan, transisi `SOFT` menjadi `HARD`, dan pemulihan otomatis. Interval 60 detik adalah parameter simulasi; nilai retry, timeout, dan jumlah percobaan produksi belum diperiksa.
3. **Notifikasi:** uji ACK dan downtime menggunakan penerima simulasi dan pastikan perubahan status tidak memicu pesan ganda.
4. **Performa:** pisahkan pengukuran biaya penjadwalan, pemeriksaan, penulisan metrik ke PostgreSQL, dan penyajian web. Jangan menganggap angka CPU container 360,10% sebagai konsumsi Nagios semata.

**Rujukan verifikasi lanjutan:** dokumentasi Livestatus Checkmk (`https://docs.checkmk.com/latest/en/livestatus.html`) dan repositori resmi Nagios Core (`https://github.com/NagiosEnterprises/nagioscore`).
