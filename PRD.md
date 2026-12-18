# Product Requirements Document (PRD): AntiHWmonitoring (RustMon v10.2.0)

Status dokumen: rilis kode v10.2.0 (17 Desember 2026) | Repositori: `Dot-Dodik/AntiHWmonitoring` | Lisensi: mengikuti ketentuan repositori.

## 1. Tujuan produk dan batas operasi

AntiHWmonitoring (`rustmon`) adalah platform pemantauan infrastruktur berbasis Rust dan PostgreSQL 16 yang menyatukan mesin penjadwalan, pengumpul metrik, antarmuka konsol bergaya Checkmk Ultimate (`/`), NOC Command Center (`/noc`), serta Historical Excel Exporter (`/export`) di dalam satu biner `server` tanpa container Apache CGI maupun server Checkmk terpisah.

Sasaran operasional sistem ini adalah memantau server Linux, server dan workstation Windows, perangkat Android PDA, serta perangkat jaringan berbasis SNMP atau agen Checkmk Raw hingga skala target 10.000 host aktif pada satu server terdedikasi.

Batas klaim operasional yang berlaku:

- Server OpenMediaVault (OMV) produksi saat ini (`Intel Core i3-7100` 4 thread, RAM 7,6 GiB) menjalankan Checkmk Community (`8081`), NOC terpisah (`3010`), AntiHWmonitoring (`8082`), dan HWMonitoring (`8083`) secara berdampingan. Mesin tersebut dibatasi paling banyak 1.500 host pada profil coexistence dan tidak dipakai untuk uji beban 10.000 host.
- Kapasitas fisik 10.000 host selama 24 jam penuh (14,4 juta laporan pada interval 60 detik) wajib dibuktikan di mesin lab terpisah (`>= 12 vCPU` dan `>= 16 GiB RAM`) menggunakan `scripts/endurance.py 24h` dan diverifikasi dengan `scripts/verify-endurance.py`.
- Pemindahan host produksi dari Checkmk ke AntiHWmonitoring hanya boleh dijalankan per gelombang melalui gerbang `cutover_batches` setelah cadangan `pg_dump`, preflight hanya-baca, dan persetujuan pemilik server tercatat.

## 2. Bahasa pemrograman, biner, dan arsitektur satu proses

Seluruh runtime inti ditulis ulang dalam bahasa pemrograman modern tanpa dependensi server monitoring eksternal.

| Komponen | Bahasa | Dependensi utama | Peran dalam sistem |
|---|---|---|---|
| Server & Core Engine | Rust (edition 2021) | `tokio`, `axum`, `tokio-postgres`, `hyper`, `hyper-util`, `ldap3` (`rustls-ring`), `serde`, `serde_json` | HTTP API, scheduler pull/hybrid, evaluator state machine, NOC worker, generator OOXML `.xlsx`, migrasi PostgreSQL |
| Agen Linux (`amd64` / `arm64`) | Rust (`agent`) | `libc`, `ureq`, `serde` | Pembaca metrik native (`statvfs`, `/proc/stat`, `/proc/meminfo`, `/proc/pressure`, `systemctl`) dan buffer offline |
| Agen Windows (`x64`) | Rust (`agent` + `win_service`) | `windows-sys` (Win32 API + SCM + TaskDialog/Wizard + static CRT) | Layanan Windows Service `AntiHWmonitoringAgent`, sensor native Win32 tanpa WMI/PowerShell, installer `.msi` WiX |
| Agen Android (`arm64-v8a`) | Java + Rust (JNI `hwandroid`) | `jni`, Android SDK 35 (`ActivityManager`, `StatFs`, `BatteryManager`, `HttpsURLConnection`) | Pengumpul telemetri perangkat PDA & APK signed |
| Database & Agregasi | SQL (PostgreSQL 16) | Query terparameter, BRIN index, `FOR UPDATE SKIP LOCKED`, advisory lock, trigger outbox | Penyimpanan state terkini, sampel mentah, rollup `5m`/`1h`/`1d`, audit log, dan antrean webhook |
| Antarmuka Web | HTML, CSS, JavaScript | Tanpa framework eksternal; tema Checkmk Raw (`#11181d`/`#13d389`), grafik `<svg>` & `<canvas>` tertanam via `include_str!` | Halaman `/` (`web/index.html`), `/noc` (`web/noc.html`), `/export` (`web/export.html`) dengan sesi cookie HttpOnly |
| Autentikasi Lokal | Rust std (`src/auth_local.rs`) | RFC 6234 SHA-256 + PBKDF2-HMAC-SHA256 `60.000` putaran + HttpOnly `rustmon_session` cookie | Akun lokal PostgreSQL (`cmkadmin` & pengguna RBAC) dan fallback LDAP |
| Otomasi & Pengujian | Python 3.11+, POSIX Shell, Node.js | `scripts/*.py`, `scripts/*.sh`, `tests/dashboard.cjs` (`jsdom`) | Smoke test 12 tahap, uji upgrade `v1.0.0` sampai `v10.0.0`, simulator 68/1.000/5.000 host, preflight & auto-update |

### Topologi biner tunggal

1. Proses `server` membaca konfigurasi lingkungan, menjalankan migrasi idempoten (`MIGRATIONS` revisi `13` sampai `26`) di bawah transaksi `pg_advisory_xact_lock(78462001)`, lalu melayani HTTP API dan aset HTML di `BIND_ADDR` (bawaan container `0.0.0.0:8080`) serta listener TLS Agent Receiver opsional pada `AGENT_RECEIVER_BIND` (bawaan port `8001`).
2. Pool koneksi dipisah menjadi `DB_WRITERS` (bawaan `4`, rentang `1..=16`) untuk jalur ingest dan penulisan, serta `DB_READERS` (bawaan `2` pada API dan `1` pada worker) untuk query dashboard, detail layanan, sesi LDAP, dan audit.
3. Tiga worker latar belakang berjalan di dalam biner yang sama sesuai peran `POLL_ROLE`:
   - Penjadwal polling (`management::schedule`) pada mode `embedded` atau `worker`.
   - Pengirim webhook (`delivery::start`) untuk notifikasi peringatan.
   - Pekerja NOC Command Center (`noc::start`, aktif kecuali `ENABLE_NOC_WORKER=0`) di bawah `pg_try_advisory_lock(78462003)`.
   - Loop maintenance di bawah `pg_try_advisory_lock(78462002)` yang memperbarui status host/ACK kedaluwarsa, menghitung rollup `5m`/`1h`/`1d` (`ENABLE_ROLLUPS`), serta membersihkan data kedaluwarsa menurut `retention_policies`.

## 3. Spesifikasi minimum perangkat keras dan perangkat lunak

| Target penggunaan | Batas aman host | CPU minimum | RAM minimum | Ruang disk & I/O | Sistem operasi / runtime |
|---|---|---|---|---|---|
| Lab & replika produksi (`68` host / `1.515` service) | `<= 100` host | 2 vCPU | 2 GiB | 10 GiB SSD | Ubuntu 22.04+, Debian 12, atau OMV 7 + Docker Compose v2 |
| Coexistence pada mesin OMV produksi | `<= 1.500` host | Intel Core i3-7100 (4 thread) | 7,6 GiB bersama service lain | 20 GiB SSD untuk volume PG | OMV 7 / Debian 12, image `ghcr.io/dot-dodik/antihwmonitoring` |
| Pilot & skala menengah | `<= 5.000` host | 6 sampai 8 vCPU | 8 sampai 12 GiB | 60 GiB NVMe / SSD | Ubuntu Server 24.04 LTS + PostgreSQL 16 terdedikasi |
| Uji ketahanan & produksi target utama (`v9.0`) | `10.000` host (250.000 sampai 500.000 service) | 12 sampai 16 vCPU | 16 sampai 32 GiB | 150+ GiB NVMe lokal (untuk retensi rollup 7d/30d/365d/1465d ~40 GiB+) | Linux 64-bit, PostgreSQL 16 + kernel parameter terkendali |
| Agen Linux | 1 host per agen | 1 core | 16 MiB RSS | 20 MiB untuk biner + spool buffer | Debian, Ubuntu, RHEL/Rocky 8+ (`amd64`/`arm64`) |
| Agen Windows | 1 host per agen | x64 64-bit | 20 MiB RAM | 25 MiB disk | Windows 10, Windows 11, Windows Server 2019/2022 (static CRT bebas `VCRUNTIME140`) |
| Agen Android | 1 perangkat | ARM64 (`arm64-v8a`) | 32 MiB | 25 MiB penyimpanan | Android 8.0 Oreo (API 26) sampai Android 15 (targetSdk 35) |

Syarat perangkat lunak pengembang dan CI: Rust toolchain `1.88.0+`, Python `3.11+`, PostgreSQL `16`, Node.js `20+` (`jsdom` pada `tests/`), dan WiX Toolset untuk membangun `.msi` Windows.

## 4. Aturan sistem dari awal sampai akhir

Seluruh alur pemantauan bekerja dalam urutan aturan berikut.

### 4.1. Aturan identitas, input, dan format laporan

1. Fungsi `valid_id` membatasi setiap nilai `site`, `host`, dan `service` agar panjangnya `1..=100` karakter dan hanya berisi huruf ASCII, angka, `.`, `_`, atau `-`. Nama `service` dari laporan v1 maupun v2 tidak boleh kosong dan duplikat metrik pada satu paket `Snapshot` ditolak HTTP `400`.
2. Jenis laporan yang diterima server meliputi:
   - `POST /api/ingest` (`DefaultBodyLimit` 16 KiB): menerima format v1 (`Report`: `cpu`, `memory`, `disk`, dan opsional `services` `0..=100%`) maupun v2 (`Snapshot`: `version = 2`, hingga `64` metrik bertipe `percent`, `celsius`, `dbm`, `ms`, atau `seconds`, plus objek `inventory` opsional). Nilai `celsius` diterima di rentang `-273.15..=10000`, `dbm` di `-200..=100`, `percent` di `0..=100`, serta `ms`/`seconds` di `0..=1e15`.
   - `POST /api/replay` (16 KiB): menyimpan ulang payload tertunda dari buffer offline agen menggunakan stempel waktu `sample_ms` dan indeks unik `samples_once(check_id, sample_ms)` untuk mencegah duplikasi data saat agen mengirim ulang.
   - `POST /api/ingest/batch` (batas 256 KiB): menerima array JSON berisi hingga 100 objek laporan tervalidasi dalam satu transaksi HTTP.
   - Adaptor protokol kompatibilitas (`src/compat.rs`, batas 256 KiB):
     - Checkmk Raw (`POST /api/ingest/checkmk` atau target pull `cmk:IP:PORT`) mem-parsing section `<<<check_mk>>>`, `<<<uptime>>>`, `<<<df>>>`, `<<<mem>>>`, dan `<<<cpu>>>`.
     - Prometheus exposition (`POST /api/ingest/prometheus`) mengekstrak metrik bertipe gauge/counter serta label `app`, `cloud`, dan `region`.
     - OpenTelemetry OTLP/HTTP JSON (`POST /api/ingest/otel`) memetakan `resourceMetrics` menjadi `Snapshot` per host disertai pengisian idempoten inventaris cloud/aplikasi agar host tidak tergandakan.
3. Layanan bawaan `CPU`, `Memory`, dan `Filesystem /` langsung diberi `decision = 'active'` saat ditemukan pertama kali; layanan tambahan dari agen awalnya diberi `decision = 'new'` sampai dipromosikan operator.

### 4.2. State machine Host dan Service

1. **Pemisahan kode status**:
   - Tabel `monitored_hosts` menyimpan status host `host_state`: `0` (`UP`), `1` (`DOWN`), dan `2` (`UNREACHABLE`).
   - Tabel `checks` menyimpan status layanan `state` (`OK`, `WARN`, `CRIT`, `UNKNOWN`) beserta `state_code` (`0`, `1`, `2`, `3`). Kode `2` bermakna `UNREACHABLE` pada host tetapi bermakna `CRIT` pada layanan.
2. **Aturan evaluasi ambang (`evaluate_rule`)**:
   - Jika nilai sensor `NULL`, hasilnya `UNKNOWN`.
   - Jika `rule_warn` atau `rule_crit` diatur admin (dan `rule_unit` cocok dengan unit sensor), evaluasi mendukung batas naik (`warn < crit`, misal CPU 80/95%) maupun batas turun (`warn > crit`, misal sisa hari sertifikat TLS 21/7 hari atau voltase minimum).
   - Perubahan aturan threshold wajib membawa `revision` terkini untuk optimistic locking; ketidakcocokan revisi mengembalikan HTTP `409 Conflict`.
3. **Transisi `SOFT` ke `HARD`, stale host, dan `parent_host`**:
   - Setiap check memiliki `max_attempts` (`1..=10`). Jika state tetap `OK`, `state_type` langsung `HARD` dengan `attempt = 1`.
   - Ketika check berubah dari `OK` ke non-`OK`, `attempt` diset `1` dengan `state_type = 'SOFT'` selama `attempt < max_attempts`. Begitu mencapai `max_attempts`, check berubah ke `HARD`.
   - Loop maintenance menganggap layanan aktif berubah menjadi `UNKNOWN` (`HARD`) bila tidak menerima sampel selama `180` detik (`seen < now() - interval '180 seconds'`).
   - Jika sebuah host tidak melapor lebih dari `180` detik dan memiliki `parent_host` di site yang sama yang juga berstatus `DOWN`/`UNREACHABLE`/stale, host anak ditandai `2` (`UNREACHABLE`); jika induknya hidup atau kosong, host anak ditandai `1` (`DOWN`).
4. **Peredaman notifikasi, `downtimes`, ACK, dan aksi massal**:
   - Trigger `notify_transition()` pada `checks` hanya memasukkan baris ke `notifications` dan `webhook_queue` bila `decision = 'active'`, `state_type = 'HARD'`, dan host/layanan tidak berada di dalam jendela `downtimes` (`now() BETWEEN starts_at AND ends_at`).
   - Setiap acknowledgement menyimpan `ack_actor` serta `ack_expires_at`. Begitu waktu kedaluwarsa lewat, maintenance membersihkan ACK secara otomatis. Perubahan status check ke nilai berbeda otomatis menghapus ACK lama agar alert baru tetap terlihat.
   - Operasi massal (`POST /api/ultimate/bulk/preview` dan `/apply`) melayani `ack`, `clear_ack`, `downtime`, `max_attempts`, serta `discover_accept` hingga 500 target per permintaan, dan dilindungi `idempotency_key` pada tabel `bulk_operations` agar pengulangan jaringan tidak mengeksekusi mutasi dua kali.

### 4.3. Mesin scheduler dan pemulihan otomatis (`src/scheduler.rs`)

1. Modul `src/scheduler.rs` mengatur `SchedulerConfig` melalui variabel lingkungan dengan batas aman:
   - `ENGINE_PROFILE`: `eco` (konkurensi 32, batch 32, interval dasar 120s), `balanced` (konkurensi 64, batch 48, interval 60s), `performance` (konkurensi 128, batch 64, interval 60s).
   - `POLL_CONCURRENCY` (`1..=256`), `POLL_TIMEOUT_SECS` (`2..=30`, bawaan `8`), `POLL_RETRY_BASE_SECS` (`5..=60`, bawaan `15`), `POLL_RETRY_MAX_SECS` (`30..=600`, bawaan `300`), `POLL_BATCH_SIZE` (`8..=256`), dan `POLL_INTERVAL_SECS` (`30..=300`).
2. Klaim target (`src/claim.sql`) mengunci baris memakai `FOR UPDATE SKIP LOCKED` agar beberapa replika poller tidak mengambil host yang sama, dan menebar waktu polling berikutnya memakai jitter `(interval + (h.id % 11))` detik.
3. Bila polling target gagal atau melewati timeout `POLL_TIMEOUT_SECS`, `consecutive_failures` bertambah (maks 1.000), `last_poll_error` dicatat (maks 240 karakter), dan jadwal `next_poll` dimundurkan dengan backoff eksponensial plus jitter deterministik per host `0..=4` detik hingga batas `POLL_RETRY_MAX_SECS`. Ketika host kembali merespons sukses, `consecutive_failures` langsung direset ke `0` dan counter `recoveries` bertambah.
4. Seluruh telemetri polling memakai counter atomik (`AtomicU64`) dan ditampilkan melalui `GET /api/ultimate/scheduler` serta menu **Scheduler** di antarmuka web.

### 4.4. Alur Setup, aturan SNMP, Service Discovery, dan Rollout Waves

1. **Aturan SNMP (`snmp_rules`)**: admin dapat membuat/mengubah/menghapus aturan SNMPv2c atau SNMPv3 dengan profil OID (`standard`, `ifaces`, `storage`, `ups`, `printer`), interval `15..=3600` detik, timeout `1..=30` detik, dan pola wildcard host (`*`, `sw-*`, dll.).
2. **Service Discovery (`POST /api/ultimate/hosts/{id}/discover`)**: operator dapat memeriksa layanan pada host yang terbagi ke dalam `monitored` (`active`), `undecided` (`new` plus hasil parsing opsional `checkmk_raw`), dan `vanished` (`ignored`), sekaligus melihat aturan SNMP yang cocok.
3. **Antrean Pending Changes (`pending_changes`)**: mutasi aturan SNMP atau discovery bertanda `stage: true` dicatat berstatus `pending`. Admin dapat meninjau daftar perubahan pada menu **Pending changes**, membatalkan seluruh antrean (`/discard`), atau mengaktifkannya secara atomik (`/activate`) beserta invalidasi cache dan pencatatan `access_audit`.
4. **Gelombang rollout (`rollout_campaigns`, `rollout_hosts`)**: admin dapat mendistribusikan pembaruan konfigurasi/agen per batch (`1..=500` host) dengan ambang batas kegagalan `max_failure_pct` (`1..=100%`). Jika persentase kegagalan laporan host (`POST /api/ultimate/rollouts/{id}/report`) melewati batas, kampanye berhenti otomatis (`halted`) dan merekam rollback ke revisi host sebelumnya.

### 4.5. Modul native NOC dan Excel Exporter

1. **NOC Command Center (`/noc`, `src/noc.rs`)**:
   - Memisahkan perangkat `INFRA` (diperingatkan 24x7) dan `ENDPOINT` (mengikuti jam operasional/kantor).
   - Menyimpan buku kontak per host (`noc_contacts`) berisi PIC, IT Ops, dan Supervisor (nama, email, chat ID Telegram, nomor WhatsApp).
   - Mendukung jadwal laporan periodik berdasar zona waktu Indonesia (`WIB` +7, `WITA` +8, `WIT` +9) yang dieksekusi oleh pemegang advisory lock `78462003` agar hanya satu replika mengirim alert per slot.
   - Ekspor CSV di `/api/noc/export` melindungi setiap sel dari eksekusi formula Excel/LibreOffice dengan membubuhkan awalan petik tunggal pada karakter awal `=`, `+`, `-`, `@`, tab, atau `\r`.
2. **Historical Excel Exporter (`/export`, `src/exporter.rs`, `src/xlsx.rs`)**:
   - Menghasilkan arsip `.xlsx` OOXML standar (ZIP + CRC-32 IEEE) secara native di Rust tanpa crate eksternal, lengkap dengan banyak sheet (`Ringkasan`, `Service Live`, `Host SLA`, `Service SLA`, `Alerts`, `Time-Series`, dan grafik `DrawingML` `LineChart`).
   - Menyediakan 14 preset rentang waktu (`5m`, `15m`, `30m`, `1h`, `3h`, `6h`, `12h`, `24h`, `3d`, `7d`, `30d`, `90d`, `365d`, `4y`) dan kurva pembanding `<canvas>` di browser yang dapat dicocokkan langsung dengan grafik API Ultimate (`/api/ultimate/checks/{id}/series`).
3. Seluruh 16 kapabilitas pembanding terhadap `AddOn-cmk-Rust` diekspos dan diverifikasi melalui `GET /api/ultimate/addon-parity` serta skrip CI `scripts/verify-addon-parity.py`.

### 4.6. Histori bertingkat, SLA jangka panjang, dan kebijakan retensi

1. Empat tier penyimpanan sampel time-series:
   - `samples` (mentah, default 7 hari, rentang `1..=90` hari) untuk grafik `1h`.
   - `samples_5m` (agregasi 5 menit, default 30 hari, rentang `7..=180` hari) dengan BRIN index `samples_5m_brin` untuk grafik `6h` dan `24h`.
   - `samples_hourly` (agregasi per jam, default 365 hari, rentang `30..=1465` hari) dengan BRIN index `samples_hourly_brin` untuk grafik `7d`/`30d` dan SLA jangka pendek.
   - `samples_daily` (agregasi harian, default 1.465 hari, rentang `90..=3650` hari) dengan BRIN index `samples_daily_brin` untuk grafik `90d`/`365d`/`4y` dan SLA tahunan.
2. Urutan retensi dijaga ketat (`raw_days <= m5_days <= hourly_days <= daily_days`) melalui `src/retention.rs` dan tabel `retention_policies`. Endpoint `/api/ultimate/retention` menampilkan proyeksi disk untuk armada saat ini serta proyeksi 10.000 host, sementara `/api/ultimate/sla` menghitung SLA armada dan layanan terendah per site pada jendela `7d`, `30d`, `90d`, atau `365d`.

### 4.7. Aturan cutover produksi dan pemulihan bencana

1. **Coexistence wajib sebelum cutover**: Checkmk (`8081`) tetap menjadi pengirim alert tunggal yang sah selama fase pilot.
2. **Gerbang keputusan cutover (`src/cutover.rs`, `cutover_batches`)**:
   - Setiap gelombang wajib mendefinisikan `wave_name`, `host_count`, berkas cadangan `pg_dump` (`backup_snapshot`), dan nama penyetuju (`approved_by`).
   - Evaluasi (`POST /api/ultimate/cutover/{id}/evaluate`) menghasilkan `abort_rollback` dan mengembalikan `notification_authority = 'checkmk'` jika `duplicate_alerts > 0`, `drift_pct > 1.0`, atau `p95_ms > 500.0`.
   - Evaluasi menghasilkan `hold` jika cadangan `pg_dump` atau persetujuan pemilik server kosong.
   - Hanya jika seluruh syarat lulus, status menjadi `promoted` dan `notification_authority` berpindah ke `rustmon`.
3. **Pembaruan tanpa downtime kompilasi & rollback**: `scripts/auto-update.sh` (bersama `compose.ghcr.yaml`) mencadangkan database dengan `pg_dump`, menarik digest image GHCR terbaru, menunggu `/healthz` HTTP `200`, dan melakukan rollback otomatis ke image sebelumnya bila pemeriksaan kesehatan gagal; `scripts/restore-backup.sh` memulihkan dump `.sql`/`.sql.gz`; `scripts/preflight-cutover.sh` memverifikasi prasyarat Compose, ruang disk kosong, cadangan terbaru, `/healthz`, dan port coexistence sebelum perubahan produksi.

## 5. Arsitektur keamanan dan penerapan 15 lapisan rekayasa

Kontrol keamanan berikut diterapkan langsung pada kode sumber dan konfigurasi deploy:

1. **Autentikasi & pemisahan token wajib**:
   - Token `ADMIN_TOKEN`, `AGENT_TOKEN`, `PULL_TOKEN`, `VIEWER_TOKEN`, dan `OPERATOR_TOKEN` wajib berbeda satu sama lain dan memiliki panjang minimal 24 karakter alfanumerik/`-`/`_` (ditegakkan fungsi `secret()` saat startup).
   - Seluruh perbandingan bearer token berjalan pada waktu konstan melalui `rustmon::secret_eq` untuk mencegah timing side-channel.
   - `HOST_TOKENS` (`site/host=token,...`) mengikat agen push pada identitas host tunggal sehingga satu host terkompromi tidak dapat memalsukan metrik host lain.
2. **Direktori LDAP & Rate Limiting**:
   - `LDAP_URL` wajib memakai protokol `ldaps://` (TLS) dengan maksimal 8 koneksi serentak (`Semaphore(8)`), pemetaan peran eksplisit `LDAP_ROLES`, serta token sesi digest tersimpan di `directory_sessions` berbatas 30 menit.
   - Endpoint `POST /api/login` menegakkan rate limiter sliding-window per 60 detik: maksimal `5` kegagalan untuk pengguna terdaftar dan maksimal `20` kegagalan untuk nama pengguna tak dikenal.
3. **Otorisasi RBAC (Viewer, Operator, Admin)**:
   - Middleware `identity::guard` menyaring seluruh endpoint konsol `/api/*` (selain `/api/login` dan jalur ingest berotentikasi token agen terpisah) dan mencatat mutasi Operator/Admin ke `access_audit`.
   - Viewer hanya membaca data dashboard/SLA/grafik/export dan menyimpan `saved_views` miliknya sendiri. Operator dapat mengelola ACK, downtime, service discovery, dan bulk action terikat `idempotency_key`. Admin mengontrol manajemen host, aturan threshold SNMP/check, rollout, kebijakan retensi, aktivasi Pending Changes, dan gerbang cutover.
4. **Hardening database & input**:
   - Seluruh query PostgreSQL memakai parameterisasi (`$1::text`, `$2::int`, dst.) serta `#[serde(deny_unknown_fields)]` pada struct payload request.
   - Batas body HTTP dibatasi `16 KiB` pada jalur standar (`DefaultBodyLimit`) dan `256 KiB` pada endpoint batch/adaptor.
5. **Hardening container, jaringan, dan header HTTP**:
   - `Dockerfile` membangun image runtime dengan pengguna non-root `USER 10001`.
   - `compose.yaml` memasang `read_only: true`, `cap_drop: [ALL]`, dan mengikat port server secara default ke `127.0.0.1` (`BIND_IP`) agar akses luar wajib melewati reverse proxy HTTPS/HAProxy.
   - Respons HTML utama menyertakan header `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, dan `cache-control: no-store`.
   - Pengirim webhook `curl` pada delivery worker dan NOC dipaksa memakai `--proto =https` (atau skema terizinkan) dan `--max-redirs 0` untuk membatasi SSRF.
   - `scripts/release-check.py` memblokir rilis bila terdapat file kunci/sertifikat sensitif (`.pem`, `.key`, `.jks`, `.keystore`, `.p12`, `.pfx`, `.pk8`, `.mobileprovision`) di `git ls-files` atau bila container tidak memakai `USER 10001`.
6. **Observabilitas & logging aman**:
   - Logging memakai format JSON satu baris (`rustmon::log_event`) ke stdout/stderr dengan stempel `ts_ms`, `level`, `component`, dan `msg`, tanpa mencetak nilai bearer token, password LDAP, atau secret `.env`.

## 6. Roadmap lengkap dari v1.0.0 sampai v10.1.0

| Versi | Ruang lingkup utama | Artefak kunci di repositori | Bukti verifikasi |
|---|---|---|---|
| `v1.0.0` - `v1.9.0` | Fondasi RustMon (`server`/`agent`), pull & hybrid, webhook, RBAC, LDAP rate limit, uji ketahanan terisolasi | `src/schema.sql`, `src/bin/server.rs`, `src/bin/agent.rs`, `scripts/endurance.py`, `scripts/benchmark.py` | Unit test, `tests/sla.sh`, `scripts/test-upgrade.py` (baseline `v1.0.0`, `v1.8.0`) |
| `v2.0.0` | Hardening `secret_eq`, `HOST_TOKENS`, kartu Per Host UI, feature separation `agent`/`server`, workflow Android release | `src/lib.rs`, `web/index.html`, `.github/workflows/android-release.yml`, `scripts/release-check.py` | `cargo clippy -D warnings`, `release-check.py 2.0.0`, baseline `v1.0.0`/`v1.8.0` |
| `v2.1.0` | Penggabungan native `AddOn-cmk-Rust` (`/noc` + `.xlsx` OOXML native `/export`), `migration 15` | `src/noc.rs`, `src/exporter.rs`, `src/xlsx.rs`, `web/noc.html`, `web/export.html` | `tests/dashboard.cjs`, `scripts/smoke.py`, baseline `v2.1.0` |
| `v3.0.0` | UI Checkmk Ultimate (`All Hosts -> Services of Host -> Detail`), pemisahan Host/Service, `SOFT`/`HARD`, downtime, HW/SW tree, installer `.msi`/`.deb`/`.rpm`/`.apk` | `src/ultimate.rs`, `src/migration_16.sql`, `src/bin/win_service.rs`, `installers/wix/hwmonitoring-agent.wxs`, `scripts/package-agent.py` | `scripts/simulate-production.py --self-test` (68 host / 1.515 service), `smoke.py` Tahap 4, `dashboard.cjs` |
| `v4.0.0` | Auto-update GHCR nol-kompilasi, rollup `5m`/`1d`, rollout gelombang auto-rollback, batch & adaptor Checkmk/Prom/OTLP, modul compliance & storage | `.github/workflows/ghcr.yml`, `compose.ghcr.yaml`, `scripts/auto-update.sh`, `src/migration_17.sql`, `src/compat.rs`, `scripts/benchmark-modules.py` | `smoke.py` Tahap 5, `--preset operator-1000`, `verify-addon-parity.py`, baseline `v3.0.0` |
| `v5.0.0` | Alur Setup lengkap: `Pending changes` (activate/discard), `SNMP rules`, `Service Discovery`, uji parser `Checkmk compat` | `src/migration_18.sql`, `/api/ultimate/changes*`, `/api/ultimate/snmp-rules*`, `/api/ultimate/hosts/{id}/discover`, `/api/ultimate/checkmk/test` | Unit test helper, `smoke.py` Tahap 6, `release-check.py 5.0.0`, baseline `v4.0.0` |
| `v6.0.0` | Mesin scheduler & state machine Rust mandiri skala 5.000 host, retry backoff eksponensial + jitter, pemulihan otomatis | `src/scheduler.rs`, `src/migration_19.sql`, `src/claim.sql`, `src/management.rs`, `/api/ultimate/scheduler` | 4 unit test `-D warnings` di `src/scheduler.rs`, `simulate-production.py --scheduler-5000`, `smoke.py` Tahap 7, baseline `v5.0.0` |
| `v7.0.0` | Histori jangka panjang, aktivasi query seri `5m`/`4y`, indeks BRIN rollup, laporan SLA agregat multi-jendela, dan `retention_policies` | `src/retention.rs`, `src/migration_20.sql`, `/api/ultimate/sla`, `/api/ultimate/retention` | Unit test `-D warnings` di `src/retention.rs`, `smoke.py` Tahap 8, baseline `v6.0.0` |
| `v8.0.0` | Verifikasi menyeluruh paritas AddOn native NOC & Excel Exporter terhadap `AddOn-cmk-Rust` tanpa proses eksternal | `src/parity.rs`, `/api/ultimate/addon-parity`, perluasan `scripts/verify-addon-parity.py` | Unit test `-D warnings` di `src/parity.rs`, uji `WIB`/`WITA`/`WIT` & CSV formula guard, `smoke.py` Tahap 9, baseline `v7.0.0` |
| `v9.0.0` | Model kapasitas 10.000 host satu server, klasifikasi tier hardware (batas OMV vs lab terdedikasi), profil biaya modul, mode `--batch` endurance | `src/capacity.rs`, `/api/ultimate/capacity`, `scripts/endurance.py --batch` | Unit test `-D warnings` di `src/capacity.rs`, `smoke.py` Tahap 10, baseline `v8.0.0`; uji fisik 24h tetap di lab terpisah |
| `v10.0.0` | Gerbang cutover produksi bertahap, pengaman otoritas notifikasi tunggal (`checkmk` vs `rustmon`), preflight Ubuntu/OMV, dan dokumentasi PRD utuh | `src/cutover.rs`, `src/migration_21.sql`, `/api/ultimate/cutover*`, `scripts/preflight-cutover.sh`, `PRD.md` | Unit test `-D warnings` di `src/cutover.rs`, `smoke.py` Tahap 11, baseline `v9.0.0` ke rev 21, `release-check.py 10.0.0` |
| `v10.1.0` | Login Checkmk Raw (`cmkadmin`/password + HttpOnly cookie), tabel 8 kolom `All hosts`, tabel 7 kolom `Services of host` + grafik inline + `Perf-O-Meter`, CRUD User, dan parser `<<<local>>>` | `src/auth_local.rs`, `src/migration_22.sql`, `/api/ultimate/users*`, `src/compat.rs`, `web/{index,noc,export}.html` | 5 unit test `-D warnings` di `src/auth_local.rs`, `compat.rs` test `<<<local>>>`, `smoke.py` Tahap 12, baseline `v10.0.0` ke rev 22 |
