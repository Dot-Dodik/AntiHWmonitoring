# Software Architecture: kontrak implementasi Rust

Dokumen 2 dari 4 · revisi 1 · [Kapasitas dan cakupan P01 sampai P10](System_Design.md) · [Data](Database_Schema.md) · [Algoritme](Monitoring_Engine.md)

## 1. Batas aplikasi

Gunakan Cargo workspace. Kompilasi server Linux dan agen Linux/Windows secara native. Antarmuka memakai Leptos dengan rendering server dan hidrasi WebAssembly. Gunakan Tokio, Axum, Tonic/Protobuf, Serde, SQLx dan tracing. Kunci versi dependensi di Cargo.lock. Nama berikut merupakan usulan modul.

| Binary | Crate internal | Tanggung jawab dan batas |
|---|---|---|
| monitor-web | ui, api, authz, query | Sesi, kebijakan akses, REST, SSE, tampilan. Semua mutasi runtime melalui command site |
| monitor-control | config, rules, discovery-plan, publisher | Validasi, diff, kompilasi snapshot, aktivasi dan rollback |
| monitor-core | scheduler, sources, evaluator, state, persistence | Penjadwalan dan commit per shard. Tidak bergantung pada UI |
| monitor-relay | replication, metrics, notifications | Pengiriman ulang, pembatasan laju, deduplikasi dan antrean gagal di site |
| monitor-agent | collectors, transport, updater | Koleksi terjadwal, cache section, identitas perangkat dan pembaruan |
| monitor-worker | bakery, inventory, events, bi, reports | Job terisolasi dengan antrean terpisah untuk paket agen, log dan laporan |

Crate domain hanya memiliki tipe dan fungsi deterministik. Port Clock, Source, Plugin, StateStore, MetricSink dan Delivery berada di lapisan aplikasi. Adapter DB dan jaringan mengimplementasikan port itu. Injeksi jam simulasi untuk pengujian replay. Pisahkan pool koneksi ingest, UI dan laporan agar laporan besar tidak menahan commit.

## 2. Alur konfigurasi P01, P02, P04

1. Operator mengubah draft dari revisi aktif. UI menampilkan perubahan miliknya dan perubahan operator lain. Gunakan ETag dan If-Match, kembalikan 412 bila draft berubah.
2. Resolusi aturan diawali dari folder host menuju root dan mengikuti posisi aturan di tiap folder. Evaluasi kondisi tag, label, host, service dan periode. Deklarasikan strategi tiap ruleset sebagai first, merge per kunci dengan nilai pertama menang, atau collect. Sertakan ID aturan pemenang dalam penjelasan parameter. Uji urutan terhadap instalasi acuan.
3. Compiler menolak siklus parent/BI, identitas service ganda, referensi plugin hilang dan interval nol. Bekukan revisi, versi plugin, hash isi, target site dan skema payload. Simpan referensi rahasia saja.
4. Site memeriksa tanda tangan, checksum, versi dan kapasitas sebelum menyatakan siap. Aktivasi menukar snapshot pada batas putaran, menyimpan revisi aktif dan membatalkan pekerjaan usang. Kirim konfirmasi per site. UI menunjukkan site tertinggal secara eksplisit.
5. Rollback menerbitkan revisi baru dengan isi sebelumnya. Pemindahan host perlu konfirmasi pencabutan dari site lama sebelum site baru boleh mengambil alih. Bawa status, downtime, acknowledgement dan nomor insiden. Tunda jika site lama belum dapat dikonfirmasi.

**Contoh:** aturan root memberi warning disk 80% dan critical 95%. Folder produksi mengubah warning ke 75%. Dengan merge per kunci, nilai efektif 75/95. Pada utilisasi 82%, preview harus menampilkan WARN dan kedua sumber nilai. Aturan first menggunakan satu objek lengkap beserta default yang ditetapkan skema.

## 3. Kontrak API P04, P05, P09

API internal versi pertama. Sediakan OpenAPI dan klien bertipe. Adapter REST Checkmk serta Livestatus mempunyai rangkaian uji tersendiri untuk atribut, filter, kode galat, paginasi dan izin. Jangan mengiklankan drop-in compatibility sebelum lulus.

| Metode dan path | Input inti | Hasil |
|---|---|---|
| POST /v1/hosts | folder_id, site_id, name, source_ref | 201 host_id dan ETag draft |
| POST /v1/hosts/{id}/discoveries | mode preview atau refresh | 202 job_id, diff bertanda revisi |
| POST /v1/discoveries/{id}/accept | daftar item, expected_revision | 200 perubahan draft atau 409 jika usang |
| POST /v1/activations | revision, site_ids, dry_run | 202 activation_id |
| GET /v1/activations/{id} | identitas operator | fase dan error per site |
| GET /v1/status | site, folder, state, cursor, limit | rows, as_of, stale_sites, next_cursor |
| GET /v1/metrics | object_id, metric, from, to, step | titik UTC, unit, interval hilang |
| POST /v1/commands | object_id, kind, expected_seq, expires_at, reason | 202 command_id, status akhir melalui GET /v1/commands/{id} |
| GET /v1/events | Last-Event-ID | stream SSE terfilter, reset bila cursor kedaluwarsa |

Setiap POST menerima Idempotency-Key. Simpan hash payload dan hasil dalam lingkup aktor serta operasi selama 24 jam. Kunci sama dengan isi berbeda menghasilkan 409. Pada timeout command, baca hasil menggunakan ID yang sama. Pengulangan tidak membuat downtime kedua. Site memeriksa versi, kedaluwarsa dan otorisasi kembali sebelum eksekusi. Perintah untuk site offline menghasilkan 503.

**Protokol internal:** mTLS per site, envelope berisi schema_version, site_id, stream, offset, event_id, revision, emitted_at dan payload. Offset naik per stream dari transaksi lokal. Pusat mengakui offset kontigu setelah commit. Kirim ulang dari offset terakhir, abaikan event_id duplikat. Gap yang lebih tua dari retensi membutuhkan resync. Tambahkan field Protobuf secara kompatibel dan jangan gunakan ulang nomor field.

## 4. Ekstensi dan agen P03, P06, P10

- Pisahkan adapter format section Checkmk, protokol agen Rust dan adapter SNMP. Buat fixture untuk encoding, separator, cached section, local check, piggyback dan data parsial. Kompatibilitas payload dan registrasi transport diuji terpisah.
- Plugin Rust bawaan berjalan native. Ekstensi WASM mendeklarasikan section, skema parameter, unit, versi dan fungsi parse, discover, check. Batasi waktu, memori dan output. Tidak ada akses jaringan atau berkas secara default. Port plugin lama satu per satu dengan pembanding hasil. Plugin Python tidak dapat dimuat langsung oleh runtime ini.
- Bakery menghitung hash dari platform, versi agen, konfigurasi dan plugin. Bangun sekali per hash, tanda tangani manifest dan paket, simpan di object storage. Agen memverifikasi platform serta tanda tangan, memasang atomik dan kembali ke versi sehat jika heartbeat gagal. Uji canary sebelum distribusi luas.
- Inventaris menyimpan snapshot dan diff per host. Piggyback membawa identitas sumber dan target, waktu observasi dan TTL. Tolak target ambigu. Host dinamis melewati masa tenggang sebelum diarsipkan.

## 5. Pengalaman operator dan kontrol akses

| Area | Implementasi dan uji |
|---|---|
| Setup | Folder tree, pencarian host, bulk edit, discovery, simulasi ruleset, pending changes dan riwayat aktivasi |
| Monitor | Ringkasan site, masalah host/service, detail output, grafik, komentar, ack, downtime, reschedule dan histori |
| Customize | Dashboard grid, view, filter, bookmark, tema, izin berbagi dan ekspor |
| Analyze | Availability, BI, inventory, Event Console, editor dan jadwal laporan |

Buat daftar padanan setiap layar menggunakan akun viewer, operator, configurator dan admin. Bandingkan urutan kolom, aksi massal, filter tersimpan, keyboard, keadaan kosong, error dan screenshot pada ukuran layar tetap. Gunakan nama dan aset produk sendiri.

Gunakan OIDC untuk login. Kebijakan awal menolak akses. Gabungkan izin aksi dari peran dengan cakupan folder, site dan contact group. Terapkan filter sebelum agregasi, termasuk grafik, SSE, ekspor dan BI. Batasi akun layanan per site. Simpan rahasia melalui secret manager, catat tindakan sensitif tanpa isi rahasia. Pisahkan identitas penandatangan paket dari worker pembangun.

## 6. Urutan implementasi

| Tahap | Kriteria selesai |
|---|---|
| A | Satu host dari draft sampai grafik dan notifikasi simulasi, termasuk restart di tengah insiden |
| B | Discovery, ruleset, UI multi-pengguna, agen dua OS, adapter SNMP dan corpus plugin prioritas lulus replay |
| C | Empat site, failover, spool, command terdeduplikasi dan uji beban sesuai System Design |
| D | Bakery, Event Console, BI, SLA, laporan, inventaris, adapter kompatibilitas dan audit seluruh matriks P01 sampai P10 |

CI menjalankan fmt, clippy, unit test, property test state machine, migrasi PostgreSQL dari versi sebelumnya, uji kontrak N dan N−1, replay, screenshot dan smoke test paket. Upgrade dilakukan dari pembaca skema baru ke penulis baru, lalu hapus field lama setelah seluruh site mengonfirmasi.
