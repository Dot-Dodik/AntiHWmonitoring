# Monitoring Engine — dari observasi ke insiden

Dokumen 4 dari 4 · revisi 1 · [Beban](System_Design.md) · [Modul Rust](Software_Architecture.md) · [Persistensi](Database_Schema.md)

Tujuan mesin adalah mengevaluasi 125.000 service per site tiap menit sambil mempertahankan urutan hasil per objek. Parameter di bawah merupakan profil uji awal. Kalibrasikan terhadap [CMC](https://docs.checkmk.com/latest/en/cmc.html), [karakteristik CMC](https://docs.checkmk.com/latest/en/cmc_differences.html) dan [notifikasi](https://docs.checkmk.com/latest/en/notifications.html) versi pembanding. Algoritme internal di sini merupakan rancangan independen.

## 1. Penjadwalan dan batas pekerjaan

1. Tetapkan shard dengan 64 bit pertama SHA-256 UUID host dalam urutan big-endian modulo 64. Seluruh service turunan tinggal di shard yang sama. Core memperbarui lease 30 detik setiap 10 detik menggunakan jam DB. Ambil lease kedaluwarsa dengan peningkatan epoch atomik.
2. Hitung fase sebagai hash stabil dari host dan sumber modulo interval dalam milidetik. Jadwal reguler berikutnya adalah kelipatan interval ditambah fase yang pertama sesudah waktu sekarang. Gunakan UTC untuk penyimpanan dan jam monotonik untuk tidur. Hindari drift akibat durasi proses.
3. Bangun min-heap per shard dari next_due. Setelah restart, gabungkan slot yang lewat menjadi satu pemeriksaan terkini dengan jitter terbatas. Catat missed_slots. Simpan slot logis naik per objek termasuk retry, terpisah dari timestamp.
4. Gabungkan permintaan dengan kunci host, sumber, versi konfigurasi dan profil akses. Hanya satu fetch aktif per kunci. Parse snapshot sekali dan evaluasi service yang jatuh tempo. Retry wajib memakai observasi baru. Bila retry dan jadwal reguler bertemu, hasilnya dihitung satu kali.
5. Gunakan antrean Tokio terbatas. Prioritas awal 60% reguler, 25% retry, 10% perintah operator, 5% discovery. Kapasitas kosong boleh dipinjam. Batasi per subnet dan sumber. Saat overload tunda discovery, gabungkan permintaan identik dan terbitkan alarm lag. Jangan menulis OK untuk data yang tidak diambil.

**Sizing awal** — per site 41,67 fetch/detik × rata-rata 2 detik ≈ 84 fetch bersamaan. Uji 128 permit per node aktif pada dua node. Pada timeout massal 10 detik dibutuhkan sekitar 417 permit per site untuk mempertahankan laju. Batasi konkurensi, ukur backlog dan sesuaikan berdasarkan file descriptor, kapasitas endpoint dan memori. Batasi payload awal 4 MiB per fetch dengan batas total buffer 512 MiB per proses. Terapkan backpressure sebelum alokasi penuh.

## 2. Pipeline dan batas kepercayaan

```mermaid
flowchart TD
    T[Timer dan command] --> F[Fetch bersama]
    F --> P[Parse section]
    P --> D[Diff discovery]
    P --> E[Check per service]
    E --> V{Revisi, lease dan slot valid?}
    V -->|Tidak| X[Catat hasil usang]
    V -->|Ya| C[Commit state dan outbox]
    C --> N[Routing dan notifikasi]
    C --> R[Replikasi ke pusat]
    C --> M[Spool metrik]
```

| Sumber | Perlakuan | Jika gagal |
|---|---|---|
| Agen native atau format Checkmk | Batas waktu total 10 detik, cache per section dengan TTL | Tandai sumber gagal, pertahankan nilai terakhir beserta umur |
| SNMP | Kelompokkan permintaan per perangkat, cache atribut statis | Batasi retry dan tandai hanya item terdampak |
| HTTP/TCP terkonfigurasi | Timer dan anggaran koneksi terpisah | Bedakan timeout, kegagalan transport dan isi respons |
| API khusus dan piggyback | Petakan sumber ke target, simpan waktu asal dan TTL | Tolak data salah target atau kedaluwarsa |
| Syslog dan trap | Normalisasi lalu cocokkan aturan Event Console | Simpan kasus tanpa mengubah host langsung |

Timeout sumber bukan bukti host DOWN. Periksa keterjangkauan dengan metode host yang dikonfigurasi. Simpan freshness terpisah. Jika sumber hilang lebih dari dua interval, tampilkan stale dan buat masalah sumber. Secara default tahan pemberitahuan service turunannya. Section hilang dari snapshot lengkap yang valid dapat menghasilkan UNKNOWN sesuai kebijakan plugin. Snapshot parsial tidak boleh menghapus hasil discovery.

**Discovery** — bandingkan himpunan (host_id, plugin, item) dari snapshot lengkap terhadap konfigurasi. Item baru berstatus new. Operator menerima menjadi active melalui aktivasi. Item tidak ditemukan menjadi vanished setelah dua snapshot lengkap berturut-turut dalam profil uji. Pertahankan UUID saat item kembali. Aturan ignored mengalahkan penerimaan otomatis. Hapus permanen hanya dengan kebijakan eksplisit.

## 3. Evaluasi dan state machine

Kontrak konseptual berikut memisahkan evaluasi murni dari I/O. Simpan nilai dengan unit dasar dan summary terpisah dari label metrik.

```rust
enum State { Pending, Ok, Warn, Crit, Unknown, Up, Down, Unreach }
struct Observation {
    object_id: uuid::Uuid,
    generation: u64,
    revision: u64,
    epoch: u64,
    slot: u64,
    observed_ms: i64,
    state: State,
    summary: String,
    metrics: Vec<(String, f64)>,
}
trait Check {
    type Section;
    type Params;
    fn evaluate(&self, data: &Self::Section, params: &Self::Params)
        -> (State, String, Vec<(String, f64)>);
}
```

Untuk disk, hitung used/total. Bila total nol hasil UNKNOWN. Uji ambang critical lebih dulu dengan operator ≥, lalu warning. Counter menggunakan delta dibagi waktu aktual. Bila reset atau waktu tidak bertambah, kosongkan sampel laju pertama. Tolak NaN dan infinity. Isolasi plugin gagal agar service lain tetap dievaluasi.

| Kondisi | Perubahan dalam profil uji | Dampak |
|---|---|---|
| Belum ada observasi | PENDING | Tidak mengirim |
| Sama dengan hard | Kosongkan candidate dan attempts | Akhiri retry |
| OK atau UP valid | Langsung HARD sehat | Tutup insiden terbuka dan evaluasi recovery |
| Masalah baru berbeda dari candidate | candidate = hasil, attempts = 1 | SOFT sampai batas tercapai |
| Masalah sama dengan candidate | Tambah attempts | Saat mencapai batas, ubah hard dan hapus candidate |
| HARD masalah berubah ke masalah lain | Pertahankan incident_id dan catat transisi | Evaluasi perubahan severity |
| Hasil lama, duplikat atau lease usang | Abaikan sebelum mutasi | Tidak menambah attempts atau mengirim metrik |

Default simulasi tiga percobaan termasuk observasi pertama, retry 15 detik, reguler 60 detik. Jika batas satu, langsung HARD. Dalam fase SOFT simpan hard sebelumnya. Jadwalkan retry bila masih ada candidate. Tentukan status host terlebih dahulu. Jika semua jalur parent terkonfirmasi putus, gunakan UNREACH untuk anak yang gagal. Bila ada parent UP dan host gagal gunakan DOWN. Jika bukti parent belum lengkap, jadwalkan verifikasi sebelum menyimpulkan. Uji profil Smart Ping secara terpisah terhadap rekaman acuan.

**Contoh replay** — host UP tanpa downtime, disk warning 75% dan critical 95%, satu penerima.

| Detik | Input | Hard setelah commit | Candidate | Aksi |
|---:|---|---|---|---|
| 0 | 70% | OK | kosong | Jadwal reguler |
| 60 | 96% | OK | CRIT 1 | Retry |
| 75 | 97% | OK | CRIT 2 | Retry |
| 76 | Ulang slot 75 | OK | CRIT 2 | Abaikan |
| 90 | 98% | CRIT | kosong | Buka insiden dan antrekan problem |
| 100 | Sticky ack | CRIT | kosong | Tahan pengingat |
| 120 | 65% | OK | kosong | Hapus ack insiden dan kirim recovery bila problem terkirim |

## 4. Notifikasi dan korelasi

- Evaluasi rule berdasarkan kontak, waktu lokal, tipe event, severity dan cakupan. Simpan revisi aturan, penerima serta alasan suppression. Periksa kembali downtime, acknowledgement, parent, flapping dan masa berlaku sebelum pengiriman.
- Ack biasa berhenti saat severity berubah, sticky bertahan sampai pulih atau kedaluwarsa dalam profil awal. Downtime memakai interval setengah terbuka [mulai, selesai). Saat berakhir, evaluasi ulang masalah yang masih terbuka. Flapping memakai jendela 21 observasi dengan ambang masuk 30% dan keluar 20% perubahan berurutan sebagai hipotesis uji.
- Identitas pengiriman terdiri dari incident_id, rule_id, recipient, channel, phase dan step. Naikkan step untuk setiap kejadian sah dalam fase yang sama. Worker mengambil baris dengan FOR UPDATE SKIP LOCKED dan menyimpan batas waktu klaim di due_at. Ambil ulang klaim macet setelah batas. Batasi pengulangan dengan backoff dan jitter, lalu karantina kegagalan permanen.
- Jika provider menerima pesan lalu worker mati sebelum commit, pengiriman ulang dapat terjadi. Teruskan kunci idempotensi bila didukung. Untuk hasil ambigu tanpa dukungan itu, tandai untuk rekonsiliasi. Kirim recovery hanya kepada penerima problem yang berhasil dan masih berhak.
- Event Console mengelompokkan per sumber, pola dan kunci korelasi selama jendela aturan. Catat first_at, last_at dan count. Event penutup mengakhiri kasus. BI mengevaluasi DAG dari daun ke akar, menghitung ulang hanya cabang terdampak. Pisahkan simulasi BI dari notifikasi nyata.

**Availability** — potong rentang status pada batas laporan, kalender layanan dan downtime. Ambil status tepat sebelum awal rentang. Laporkan durasi UNKNOWN, stale dan tanpa data tersendiri. Contoh kebijakan SLA mengecualikan downtime terencana dan gap, lalu menghitung 100 × durasi OK / durasi yang memenuhi syarat. Jika penyebut nol tampilkan N/A. Bekukan kebijakan bersama laporan agar dapat direproduksi.

## 5. Uji kegagalan dan observabilitas

| Injeksi | Invarian yang diuji |
|---|---|
| Lease kedaluwarsa saat fetch | Epoch lama tidak dapat menulis setelah pemilik baru mengambil alih |
| Aktivasi ketika retry berlangsung | Hasil revisi lama ditolak, objek dijadwalkan ulang |
| Restart setelah commit sebelum ACK | Insiden tetap satu, offset diterapkan sekali |
| 2.500 host satu site timeout | Memori terbatas, lag terlihat dan tidak ada banjir notifikasi turunan |
| WAN putus dan spool 80% penuh | Alarm lokal, cadangan untuk history, gap metrik terukur bila penuh |
| Sumber pulih saat pesan masih mengantre | Batalkan problem basi, tidak ada recovery tanpa problem terkirim |
| Waktu mundur dan perubahan DST | Tidak ada slot ganda, kalender dievaluasi di zona yang benar |

Ekspor scheduler_lag_seconds, fetch_duration_seconds, checks_total, stale_objects, rejected_results_total, lease_renew_errors_total, spool_bytes, oldest_pending_seconds, delivery_total dan projection_lag_seconds. Batasi label ke site, shard, sumber, kelas hasil atau kanal. Simpan ID objek dalam log terstruktur. Jalankan canary terpisah yang membuat masalah sintetis dan memeriksa seluruh jalur sampai kanal uji. Ukur hasil dengan gerbang produksi pada System Design.
