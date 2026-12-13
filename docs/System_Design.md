# System Design — platform monitoring Rust

**Target rancangan** · 10.000 host aktif dalam satu organisasi, empat site, satu tampilan pusat. Dokumen 1 dari 4 · revisi 1.

Mulai dari beban di bawah. Untuk implementasi baca [Software Architecture](Software_Architecture.md), [Database Schema](Database_Schema.md) dan [Monitoring Engine](Monitoring_Engine.md). Semua angka merupakan hipotesis untuk pengujian. Belum ada benchmark atau sertifikasi kesetaraan.

## 1. Apa arti setara Enterprise?

[Pengumuman resmi](https://forum.checkmk.com/t/new-checkmk-editions-lineup/57743) menyebut Checkmk Pro sebagai nama baru Enterprise. Gunakan Enterprise 2.4 sebagai acuan awal untuk instalasi lama. Sebelum uji banding, catat edisi, patch persis, konfigurasi, zona waktu, paket ekstensi dan daftar integrasi milik instalasi pembanding. Tautan manual di bawah mengikuti versi terbaru dan dapat berubah. Prioritaskan perilaku versi pembanding bila ada perbedaan.

Targetnya implementasi Rust independen dengan alur operator dan hasil yang dapat dibandingkan. Belum ada jaminan tampilan identik, kompatibilitas biner CMC, semua plug-in, API, berkas konfigurasi maupun pemulihan backup Checkmk langsung. Buat inventaris per layar, endpoint, aturan dan plug-in sebelum menyebut cakupan lengkap.

| ID | Alur acuan dan manual | Bukti penerimaan yang harus dikumpulkan |
|---|---|---|
| P01 | [Setup dan aturan](https://docs.checkmk.com/latest/en/wato_rules.html) | Folder, tag, label, grup, pewarisan, parameter efektif, perubahan tertunda dan aktivasi parsial menghasilkan diff yang sama |
| P02 | [Discovery](https://docs.checkmk.com/latest/en/wato_services.html) | Bandingkan layanan baru, diterima, hilang, diabaikan dan label sesudah dua kali discovery |
| P03 | [Core](https://docs.checkmk.com/latest/en/cmc.html) dan [perilaku CMC](https://docs.checkmk.com/latest/en/cmc_differences.html) | Replay data agen, SNMP, active check, parent, Smart Ping dan flapping. Cocokkan status, waktu transisi dan metrik |
| P04 | [Distributed monitoring](https://docs.checkmk.com/latest/en/distributed_monitoring.html) | Periksa hak akses lintas site, status saat WAN putus, replikasi konfigurasi dan perintah operator |
| P05 | [Notifikasi](https://docs.checkmk.com/latest/en/notifications.html) | Cocokkan penerima, waktu, eskalasi, bundling, acknowledgement, downtime dan recovery |
| P06 | [Agent Bakery dan pembaruan](https://docs.checkmk.com/latest/en/agent_deployment.html) | Bandingkan isi paket Linux/Windows, registrasi, kebijakan per folder, verifikasi tanda tangan dan rollback |
| P07 | [Event Console](https://docs.checkmk.com/latest/en/ec.html) | Replay syslog dan trap. Bandingkan klasifikasi, korelasi, hitungan, kedaluwarsa dan tiket |
| P08 | [BI](https://docs.checkmk.com/latest/en/bi.html) dan [laporan](https://docs.checkmk.com/latest/en/reporting.html) | Cocokkan agregasi, simulasi, grafik, availability, SLA dan PDF terjadwal termasuk pergantian zona waktu |
| P09 | Monitor, Customize dan integrasi | Rekam navigasi, pencarian, dashboard, view, filter, peta, grafik, REST dan query Livestatus yang benar-benar digunakan |
| P10 | Inventaris dan sumber khusus | Bandingkan perubahan HW/SW, piggyback, host dinamis, cluster, perangkat jaringan, virtualisasi, container dan cloud per integrasi |

Semua baris berstatus **dirancang, belum diuji**. Setiap kasus menyimpan input tersanitasi, jam simulasi, keluaran acuan, keluaran Rust dan diff. Kesetaraan ketat mensyaratkan nol selisih tak terjelaskan, termasuk teks dan screenshot untuk layar sasaran. Selisih yang disetujui tetap dicatat sebagai penyimpangan.

## 2. Besaran beban

| Besaran | Rumus | Total | Per site seimbang |
|---|---|---:|---:|
| Host | 4 × 2.500 | 10.000 | 2.500 |
| Service | host × 50 | 500.000 | 125.000 |
| Pengambilan data bersama per detik | host / 60 | 166,67 | 41,67 |
| Evaluasi service per detik | service / 60 | 8.333,33 | 2.083,33 |
| Sampel per detik | evaluasi × 3 | 25.000 | 6.250 |
| Seri aktif | service × 3 | 1.500.000 | 375.000 |

Model dasar memakai satu snapshot agen per host. Hitung host check, retry, SNMP multi-request, active check, log dan discovery terpisah. Contoh tambahan 20.000 active check tiap 30 detik menambah 667 operasi/detik. Jika 100.000 dari 500.000 service berinterval 15 detik dan sisanya 60 detik, total naik ke 13.333 evaluasi/detik. Gunakan jumlah per kelas dibagi interval untuk setiap site, termasuk site terpadat.

- Snapshot rata-rata 64 KiB menghasilkan 10,92 MB/detik trafik masuk lokal sebelum overhead. Jangan kirim seluruh snapshot ke pusat.
- 2,16 miliar sampel/hari × 30 hari × asumsi 2 byte/sampel × 2 replika × 1,5 ruang cadangan ≈ 389 GB desimal. Ukur indeks, churn, compaction, WAL, backup dan rollup terpisah. Pada 8 byte kebutuhan dasar menjadi 1,56 TB.
- Spool WAN 6 jam pada 25.000 sampel/detik × 32 byte terenkode × faktor 2 ≈ 34,56 GB total, 8,64 GB/site. Ukur ukuran nyata termasuk metadata. Sediakan kuota terpisah untuk event dan notifikasi.
- Jika 1% service berubah per menit, terjadi 7,2 juta transisi/hari. Pada 400 byte/baris, 90 hari ≈ 259 GB sebelum indeks dan replika. Uji badai kegagalan secara terpisah.

## 3. Topologi dan batas kegagalan

```mermaid
flowchart TD
    UI[Browser] --> API[API pusat]
    API --> PG[(PostgreSQL pusat)]
    API --> Q[Query status dan grafik]
    PG --> C[Compiler konfigurasi]
    C -->|Snapshot bertanda tangan| S[Core di setiap site]
    A[Agen dan perangkat] -->|Observasi| S
    S --> L[(PostgreSQL site dan spool)]
    L --> N[Notifikasi lokal]
    L -->|Delta status| PG
    L -->|Batch metrik| M[(VictoriaMetrics)]
    Q --> PG
    Q --> M
```

Satu host mempunyai satu site pemilik. Setiap site menjalankan dua node core aktif dan satu cadangan dengan 64 shard logis. Setiap node harus mampu membawa separuh beban site. Rebut shard melalui lease DB lokal. Gunakan primary dengan standby sinkron, quorum pemilihan terpisah dan isolasi primary lama sebelum promosi. Tanpa quorum, hentikan penulisan status dan pengiriman baru. Jangan memindahkan host otomatis ke site lain saat WAN putus.

Pusat mengelola konfigurasi, pengguna, histori gabungan dan grafik. Site menyimpan revisi aktif terakhir, timer, status, riwayat lokal dan antrean pengiriman. Saat WAN terputus, pemeriksaan dan notifikasi lokal tetap berjalan selama dependensi lokal tersedia. UI menampilkan umur data dan menolak perintah yang memerlukan konfirmasi site offline. Sesudah tersambung, kirim perubahan baru lebih dahulu dan kejar backlog lewat jalur terpisah. Pulihkan gap urutan dengan snapshot konsisten dan watermark.

## 4. Titik awal pengujian infrastruktur

| Komponen | Alokasi awal untuk lab | Indikator untuk menambah kapasitas |
|---|---|---|
| Core per site | 3 × 8 vCPU, 16 GiB, NVMe 100 GB per node | lag scheduler, waktu evaluasi, memori antrean |
| DB per site | 2 × 8 vCPU, 32 GiB, NVMe 250 GB per node + witness | latensi commit, lag replika, umur spool |
| API dan worker pusat | 3 × 4 vCPU, 8 GiB | p95 query, jumlah koneksi, antrean laporan |
| DB pusat | 2 × 16 vCPU, 64 GiB, NVMe 1 TB per node + witness | pertumbuhan partisi, IOPS, vacuum |
| Metrik pusat | 3 storage × 8 vCPU, 32 GiB, 1 TB NVMe, dua replika data. Dua instance tiap peran ingest dan query | kardinalitas, ruang kosong, latensi grafik |

Angka ini untuk pengadaan lingkungan uji awal. PostgreSQL, penyimpanan objek dan VictoriaMetrics merupakan dependensi eksternal. Bila seluruh dependensi juga wajib Rust, desain penyimpanan perlu ditinjau ulang.

## 5. Gerbang produksi

1. Naikkan beban dari 100 ke 1.000 lalu 10.000 host. Jalankan 24 jam pada beban dasar, 30 menit pada dua kali laju dan 10 menit pada tiga kali laju. Gunakan sebaran ukuran snapshot nyata. Ukur CPU, RSS, disk, jumlah seri, byte per sampel dan antrean per site.
2. Pada beban dasar targetkan p99 keterlambatan mulai <5 detik, p95 commit ke tampilan <10 detik, p95 daftar 100 baris <500 ms dengan 100 pengguna, p95 HARD ke antrean kanal <5 detik. Waktu tunggu penerima eksternal diukur terpisah.
3. Matikan satu core, promosikan standby dan putuskan WAN enam jam. Target pengambilalihan shard <60 detik, nol transisi terkonfirmasi hilang untuk kegagalan satu node dan backlog habis dalam tiga jam setelah WAN pulih. Ini memerlukan throughput total minimal 3× normal selama pengejaran.
4. Uji pemulihan backup terenkripsi di lingkungan terpisah tiap bulan. Target bencana seluruh site RPO 15 menit dan RTO 4 jam hanya jika arsip WAL dan snapshot telah tersalin ke lokasi lain. Laporkan umur backup sebenarnya saat WAN putus.
5. Jalankan paralel dengan sistem acuan selama 14 hari tanpa mengirim notifikasi produksi dari Rust. Pindah bertahap 1%, 10%, 50%, 100%. Hanya satu sistem mengirim per host. Jika status atau penerima berbeda, hentikan gelombang, kembalikan kepemilikan dan rekonsiliasi insiden terbuka.
