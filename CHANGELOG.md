# Changelog

## [0.3.1] - 2026-12-18

- **Penyelarasan identitas rilis ke `v0.3.1` (penomoran ulang rilis aktif dari `10.2.0`)**:
  - Memperbarui `Cargo.toml`, `android/Cargo.toml`, `Cargo.lock`, `android/Cargo.lock`, `compose.yaml`, `compose.ha.yaml`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/android-release.yml`, `installers/wix/hwmonitoring-agent.wxs`, `installers/wix/License.rtf`, `src/bin/win_service.rs`, `web/index.html`, `README.md`, `RELEASE.md`, `PRD.md`, `ROADMAP.md`, dan `android/README.md` ke `0.3.1` / `v0.3.1`.
  - Menaikkan `versionCode` pada `android/build.gradle` secara monoton dari `100200` ke `100301` (`versionName '0.3.1'`) agar pembaruan APK Android di tempat tetap diizinkan tanpa error downgrade.
  - Merapikan sisa label versi lama pada judul/badge `web/index.html` (`v10.1`/`v10.2`), judul GUI agen Windows (`v3.0.0`), deskripsi service & `License.rtf` WiX (`v4.0.0`), serta contoh unduhan `.deb` di `README.md` (`v2.1.0`).
- **Fitur dan perbaikan sejak `10.2.0`**:
  - `bd70379`: `now_unix_ceil()` di `src/exporter.rs` agar sampel sub-detik pada detik berjalan ikut masuk ke rentang waktu ekspor default.
  - `076f1bb`: adopsi kolektor Windows kaya (`CPU_Info`, `FAN_Health`, `Health_RAM`, `Storage_Health_*` SMART, `Health_Battery`, NIC, `Info_OS`/`Info_Office`, `Remote_Access_ID`, dan `Ping_*`) beserta inventaris HW/SW di agen native Windows.
  - `cf3e9ee`: penyatuan shell navigasi Dashboard, NOC Command Center, dan Excel Exporter dengan sidebar persisten, tombol header tetap, transisi halus `?embed=1`, dan sinkronisasi tema.

## [10.2.0] - 2026-12-17

- **Plugin Autentikasi Native 2FA TOTP, Google OIDC Toggle, RBAC 5 Role & Lupa Password Email/WhatsApp (`src/migration_26.sql`, `src/auth_plugin.rs`, `src/auth_local.rs`, `src/identity.rs`, `src/ultimate.rs`, `src/noc.rs`, `web/index.html`)**:
  - Menambahkan `auth_settings` berisi tombol ON/OFF runtime untuk **2FA TOTP Global**, **Google Login OIDC**, dan **Lupa Password Mandiri** melalui `GET/POST /api/auth/settings` sambil tetap mempertahankan login username/password, token Bearer, dan LDAP yang sudah ada.
  - Menerapkan TOTP RFC 6238 SHA-1 (beserta generator QR SVG offline tanpa layanan luar), challenge single-use anti-race, anti-replay `last_totp_step`, lockout akun 10 kegagalan / 15 menit, rahasia TOTP/Google terenkripsi AES-256-GCM at-rest, serta 10 Backup Codes (`bch1$...`) ber-hash HMAC-SHA256 sekali pakai.
  - Memperluas hierarki RBAC lokal & direktori menjadi 5 level (`viewer`, `auditor`, `operator`, `admin`, `superadmin`) dengan akses audit terpisah untuk `auditor` tanpa hak tulis dan isolasi privilege `superadmin`.
  - Menambahkan kolom `whatsapp` + manajemen profil/kontak mandiri (`/api/auth/profile/contact`) dan fitur **Lupa Password** (`/api/auth/forgot-password` & `/api/auth/reset-password`) bagi seluruh role bersyarat memiliki Email atau nomor WhatsApp terdaftar serta kanal pengiriman aktif di NOC, beserta pencabutan sesi lama atomik.
  - Menambahkan Google OAuth2/OIDC strict (`PKCE S256`, `state`, `nonce`, fetch anti-redirect `rustls`, verifikasi RS256 JWKS, cek `email_verified` & Workspace `hd`, tanpa auto-signup dan tanpa pemberian `admin` otomatis).

- **Integrasi mTLS agen `cmkagent-rust` Tahap A–D (`docs/mTLS_Protocol_Audit.md`, `src/migration_25.sql`, `src/agent_ca.rs`, `src/agent_receiver.rs`, `src/cmk_mtls.rs`, `src/management.rs`, `src/bin/server.rs`)**:
  - **Tahap A (Audit Protokol)**: mendokumentasikan wire header `"16"`, prefix payload TLS `\x00\x00\x01` + zlib, pemetaan SNI huruf kecil UUID, validasi `CnNoUuidClientVerifier`, dan endpoint receiver/renew di `docs/mTLS_Protocol_Audit.md`.
  - **Tahap B (Agent CA Mandiri)**: membangkitkan Agent CA ECDSA P-256 mandiri terpisah dari CA Caddy/Checkmk lengkap dengan verifikasi tanda tangan CSR PKCS#10 v1, ekstensi AKI/SAN, penyimpanan terbatas (`0o700`/`0o600`), enkripsi DB (`AES-256-GCM`), rotasi CA berjendela overlap, dan backup/restore terenkripsi PBKDF2 + AES-GCM.
  - **Tahap C (Registration Receiver `AGENT_RECEIVER_BIND` port `8001`)**: menyediakan listener TLS `discover-receiver`, `/agent-receiver/register_existing`, `/agent-receiver/register_existing_token`, dan `/agent-receiver/renew_certificate/{uuid}` (mTLS wajib), menolak token kedaluwarsa (`410`), replay/duplikasi (`409`), dan identitas/CSR tidak valid (`400`/`403`/`404`).
  - **Tahap D (Pull mTLS Port `6556` `cmk-mtls:`)**: pull terotentikasi dua arah (`tokio-rustls` + dekoder zlib RFC 1950/1951 terbatas 2 MiB) yang memverifikasi sertifikat terhadap Agent CA saja dan menolak CA asing, sertifikat kedaluwarsa, maupun respon TCP plain tanpa fallback.

- **Adopsi lanjutan HWMonitoring & hardening production-ready (`src/migration_24.sql`, `src/management.rs`, `src/exporter.rs`, `src/noc.rs`, `src/ultimate.rs`, `src/bin/server.rs`, `src/bin/agent.rs`, `web/index.html`, `web/export.html`, `compose.yaml`)**:
  - Menambahkan `host_config_history` (hingga 20 revisi/host), endpoint `GET /api/hosts/{id}/history`, `POST /api/hosts/{id}/restore`, dan mutasi massal atomik `POST /api/host-changes` (`1..=50` host berurutan `FOR UPDATE`), serta UI riwayat & edit kelompok di `web/index.html`.
  - Menegakkan backpressure push `MAX_PENDING_PUSH` (`429`) dengan task terlepas agar slot tidak bebas sebelum SQL selesai, batas konkurensi hashing PBKDF2 (`AUTH_HASH_CONCURRENCY`), pencabutan `user_sessions` saat ubah sandi/role/status, minimal sandi 8 karakter, dan pembersihan permanen laporan cacat di `buffer::drain`.
  - Menghilangkan *cache stampede* dan invalidasi berlebih pada `EngineState` summary cache, mengakuisisi `EXPORT_SLOTS` sebelum membuka koneksi PostgreSQL, menambah ekspor `host_sla` berbasis `host_observations` 24 jam, dukungan jadwal `1825` hari, `GET /api/checks/{id}/series` & `/api/checks/{id}/xlsx`, kolom `checks.perfdata`, petunjuk 24 jam pada NOC untuk baterai/storage `UNKNOWN` basi (>180s), serta endpoint Prometheus `GET /api/metrics`.

- **Adopsi Checkmk `<<<local:cached(ts,ttl)>>>` & `Hostname:` guard (`src/compat.rs`)**: menambahkan validasi usia cache `cached(stamp, ttl)` agar metrik kedaluwarsa otomatis berstatus `UNKNOWN` serta menolak output yang tidak cocok dengan `Hostname:` target.
- **Discovery `Accept all` atomik & observasi host eksplisit (`src/migration_23.sql`, `src/management.rs`, `src/detail.sql`, `web/index.html`)**: menambahkan `POST /api/hosts/{id}/services/accept-all` dengan penguncian revisi `FOR UPDATE`, tabel serta endpoint `/api/hosts/{id}/observations` lengkap dengan pemicu transisi status host, serta pemisahan `unknown_state_seconds` dan `gap_seconds` pada ringkasan SLA 24 jam.
- **Simulasi dampak ambang, jurnal `rule_history`, dan pemulihan atomik (`src/rules.rs`, `web/index.html`)**: menyimpan histori perubahan rule ke PostgreSQL (`rule_history`), menyediakan pratinjau simulasi `POST /api/checks/{id}/rule/simulate`, endpoint `GET /api/checks/{id}/rule/history`, dan `POST /api/checks/{id}/rule/restore` yang mengembalikan seluruh kelompok secara atomik bila revisi cocok.
- **Ekspor `.xlsx` berbatas `Semaphore`, snapshot `REPEATABLE READ READ ONLY`, redaksi Viewer, dan jadwal harian (`src/exporter.rs`, `web/export.html`)**: mengisolasi kueri ekspor dalam transaksi `REPEATABLE READ READ ONLY`, membatasi 2 ekspor berat serentak, menambahkan deteksi overflow `LIMIT N+1`, menyamarkan catatan operator pada unduhan Viewer, dan menghadirkan penjadwal laporan harian `/api/export/schedules` beserta UI di tab ketiga `/export`.
- **Tata letak widget per akun/site & perbaikan penuh CI (`web/index.html`, `compose.yaml`, `scripts/release-check.py`, `scripts/verify-addon-parity.py`, `.github/workflows/*.yml`)**: menambahkan editor urutan dan lebar kartu ringkasan dashboard, menyelaraskan tag image `pull-demo` di `compose.yaml` dan memperketat `scripts/release-check.py`, menambahkan `?format=csv` di `scripts/verify-addon-parity.py`, mengaktifkan cache Gradle di workflow Android, serta memperluas `scripts/smoke.py` Tahap 13 dan `scripts/test-upgrade.py` baseline `v10.1.0`.

## [10.1.3] - 2026-12-16

- **Serialisasi `timestamptz` ke JSON pada `get_retention` (`src/ultimate.rs`)**: membungkus `r.updated_at` dengan `to_jsonb(r.updated_at)` agar `GET /api/ultimate/retention` serta `POST /api/ultimate/retention` tidak mengalami panic konversi tipe `tokio_postgres` saat dibaca ke `serde_json::Value`.
- **Optimasi PBKDF2-HMAC-SHA256 & kesiapan startup biner debug (`src/auth_local.rs`, `src/bin/server.rs`, `scripts/test-snmp.sh`, `scripts/test-ha.sh`, `scripts/test-workers.sh`)**: mengekstrak prekomputasi state blok `ipad`/`opad` di stack agar `pbkdf2_sha256` berjalan tanpa 60.000 alokasi heap `Vec` per hash, melewati hashing admin awal bila akun sudah ada di `local_users`, dan mengganti jeda `sleep` tetap menjadi polling `/healthz` terikat pada skrip uji terisolasi.
- **Diagnostik Compose CI (`.github/workflows/ci.yml`)**: menambahkan `docker compose logs --tail=80 server` pada langkah diagnostik kegagalan Compose.

## v10.1.2 · Pemulihan Penuh CI/CD, Windows WiX `.msi`, Android JNI, LDAPS Auth, dan Konkurensi GHCR

- **Kepatuhan Rust `1.88.0` & jembatan Android JNI (`src/compat.rs`, `android/bridge.rs`)**: merapikan argumen `format!` di `src/compat.rs` agar lulus `cargo +1.88.0 clippy --locked --all-targets -- -D warnings` serta melengkapi field `summary` dan `state_override` pada struct `Metric` di `android/bridge.rs`.
- **Autentikasi kosong & balapan boot UI (`src/identity.rs`, `web/index.html`)**: mengembalikan HTTP `401` pada payload login dengan password kosong agar konsisten dengan `scripts/test-directory.py`, serta menambahkan penjaga `ticket !== seq` di `catch` `refresh()` `web/index.html` supaya uji `tests/dashboard.cjs` bebas balapan request awal.
- **Perbaikan installer Windows WiX `.msi` & GHCR concurrency (`installers/wix/hwmonitoring-agent.wxs`, `.github/workflows/ghcr.yml`)**: menghapus atribut kosong `Value=""` penyebab `CNDL0006` pada properti `SERVER_ADDR`, `AGENT_TOKEN`, dan `MONITOR_HOST`, serta menserialisasi push image GHCR dengan grup concurrency agar push `main` dan tag rilis tidak bertabrakan.

## v10.1.1 · Perbaikan Visibilitas Kompilasi & Kepatuhan Clippy Penuh untuk Build Docker

- **Perbaikan visibilitas dan ruang lingkup Rust (`src/protocol.rs`, `src/ultimate.rs`, `src/compat.rs`, `src/auth_local.rs`, `src/scheduler.rs`, `src/parity.rs`, `src/bin/server.rs`)**: membuka visibilitas `Unit::accepts`, mengimpor `rustmon::valid_id` di `src/ultimate.rs`, menyesuaikan pengulangan byte di `src/auth_local.rs`, serta menuntaskan seluruh peringatan `clippy` `-D warnings` sehingga `cargo clippy --locked --all-targets -- -D warnings` dan `cargo test --locked` (42 unit test) lulus bersih untuk image Docker dan GHCR.

## v10.1.0 · Login Username/Password Gaya Checkmk Raw, Tampilan `All hosts` 8 Kolom, `Services of host` 7 Kolom, dan Parser `<<<local>>>`

- **Autentikasi pengguna lokal PBKDF2 & sesi cookie HttpOnly (`src/auth_local.rs`, `src/migration_22.sql`, `src/identity.rs`, `src/bin/server.rs`, `src/ultimate.rs`)**: skema revisi 22 menambah tabel `local_users`, `user_sessions`, dan kolom `checks.summary`; startup otomatis menyiapkan akun awal `cmkadmin` (kata sandi dari `ADMIN_PASSWORD` atau fallback `ADMIN_TOKEN`); `POST /api/login` menerbitkan cookie `rustmon_session` berbatas 12 jam lintas `/`, `/noc`, dan `/export`; serta endpoint `/api/ultimate/users*` untuk CRUD akun RBAC dengan proteksi admin aktif terakhir dan ganti password mandiri.
- **Tampilan Checkmk Raw 2.5.0p14 & grafik inline (`web/index.html`, `web/noc.html`, `web/export.html`)**: halaman login username/password tanpa memaksa token (token API opsional tersembunyi untuk kompatibilitas otomasi), tabel `All hosts` 8 kolom (`State | Host | Icons | OK | Wa | Un | Cr | Pd`), tabel `Services of host` 7 kolom (`State | Service | Icons | Summary | Age | Checked | Perf-O-Meter`) dengan pemisah pipa Checkmk dan grafik `<svg>` inline yang dapat dibuka langsung per baris, serta snapin kanan (`Tactical Overview`, `Service Speed-O-Meter`, `Site status`, `Server time`).
- **Kompatibilitas plugin `<<<local>>>` Checkmk (`src/lib.rs`, `src/protocol.rs`, `src/compat.rs`, `src/report.sql`, `src/management.rs`)**: batas metrik per snapshot dinaikkan menjadi 128 layanan, nama layanan mendukung spasi/titik dua/garis miring lewat `valid_service_id`, serta parser `<<<local>>>` mengekstrak status, perfdata, dan teks ringkasan ke `checks.summary`.

## v10.0.0 · Kesiapan Produksi, Gerbang Cutover Bertahap, dan PRD Sistem Lengkap

- **Skema revisi 21 (`src/migration_21.sql`) dan gerbang keputusan cutover (`src/cutover.rs`)**: tabel `cutover_batches` beserta fungsi evaluasi `evaluate_cutover_gate` yang menahan perpindahan (`hold`) bila cadangan `pg_dump` atau persetujuan pemilik server belum terisi, serta membatalkan otomatis (`abort_rollback`) bila ditemukan notifikasi ganda, selisih status `> 1,0%`, atau latensi p95 `> 500 ms`.
- **API, skrip preflight, dan UI Cutover (`src/ultimate.rs`, `scripts/preflight-cutover.sh`, `web/index.html`)**: endpoint `GET/POST /api/ultimate/cutover` dan `POST /api/ultimate/cutover/{id}/evaluate` dengan jejak `access_audit`, skrip pemeriksaan hanya-baca Ubuntu/OMV `scripts/preflight-cutover.sh`, menu sidebar `#navCutover` (**Production cutover**), serta Tahap 11 di `scripts/smoke.py`.
- **Dokumen spesifikasi penuh (`PRD.md`)**: dokumentasi utuh mencakup tujuan, topologi satu biner, daftar bahasa dan dependensi, syarat minimum perangkat keras per skala, seluruh aturan teknis dari ingest hingga pemulihan bencana, 15 lapisan keamanan, dan roadmap `v1.0.0` sampai `v10.0.0`.

## v9.0.0 · Model Kapasitas 10.000 Host, Profil Biaya Modul, dan Protokol Uji Ketahanan 24 Jam

- **Modul kapasitas & profil biaya modul (`src/capacity.rs`, `src/ultimate.rs`, `src/bin/server.rs`)**: endpoint `GET /api/ultimate/capacity` menyediakan proyeksi beban kerja (`68` replika, `10.000 x 25` target utama, dan `10.000 x 50` kepadatan tinggi), perbandingan profil biaya `core-ingest`/`core+rollups`/`core+noc`/`full-ultimate`, klasifikasi hardware (`entry-coexistence` maksimal `1.500` host untuk OMV `i3-7100` vs lab terdedikasi minimal `12 vCPU / 16 GiB RAM`), dan status eksplisit gerbang ketahanan fisik 24 jam (`verified_in_repo: false`).
- **Mode batch endurance & UI (`scripts/endurance.py`, `scripts/smoke.py`, `web/index.html`)**: opsi `--batch` pada `scripts/endurance.py` untuk pengujian 10.000 host berdensitas tinggi, Tahap 10 pada `scripts/smoke.py`, serta menu sidebar `#navCapacity` (**10k capacity**).

## v8.0.0 · Verifikasi Menyeluruh AddOn Native (NOC Command Center & Excel Exporter)

- **Matriks paritas biner tunggal (`src/parity.rs`, `src/ultimate.rs`, `src/bin/server.rs`)**: endpoint `GET /api/ultimate/addon-parity` dan 16 kapabilitas terverifikasi tanpa container `AddOn-cmk-Rust` atau Apache CGI terpisah, mencakup klasifikasi `INFRA`/`ENDPOINT`, Cardbook, jadwal `WIB`/`WITA`/`WIT`, HA lock `78462003`, proteksi formula CSV, dan 14 preset `.xlsx` + grafik DrawingML.
- **Perluasan uji paritas otomatis (`scripts/verify-addon-parity.py`, `scripts/smoke.py`)**: uji putaran jadwal `WIB`/`WITA`/`WIT` (`+7`/`+8`/`+9`), verifikasi formula CSV (`=CMD`), unduhan `.xlsx` untuk cakupan `full`, `host_sla`, `service_sla`, `alerts`, dan `rrd_stats`, serta Tahap 9 di `scripts/smoke.py`.
- **Antarmuka AddOn Parity (`web/index.html`)**: menu sidebar `#navAddonParity` (**AddOn parity**) menampilkan status biner tunggal dan matriks 16 kapabilitas.

## v7.0.0 · Histori Jangka Panjang, Rollup 5m/1h/1d, SLA Multi-Rentang, dan Kebijakan Retensi

- **Skema revisi 20 (`src/migration_20.sql`)**: menambahkan tabel konfigurasi `retention_policies` (`raw_days`, `m5_days`, `hourly_days`, `daily_days`, `audit_days`) serta indeks BRIN pada `samples_5m`, `samples_hourly`, dan `samples_daily`.
- **Modul retensi & proyeksi kapasitas disk (`src/retention.rs`, `src/bin/server.rs`)**: validasi urutan retensi antar tier, estimasi ukuran PostgreSQL untuk armada aktif maupun proyeksi 10.000 host (25 layanan per host), serta pembersihan otomatis berbasis kebijakan retensi di loop maintenance.
- **Kueri seri `5m`, SLA multi-rentang, dan tampilan UI (`src/ultimate.rs`, `web/index.html`)**: endpoint `GET /api/ultimate/sla` (jendela `7d`/`30d`/`90d`/`365d`), `GET/POST /api/ultimate/retention`, pengaktifan tier `samples_5m` serta rentang `4y` pada grafik seri, dan menu **SLA & Retention** (`#navSlaRetention`).

## v6.0.0 · Mesin Scheduler & State Machine Rust Mandiri (Skala 5.000 Host)

- **Modul scheduler mandiri & backoff eksponensial (`src/scheduler.rs`)**: mendukung profil `eco`/`balanced`/`performance`, batas konkurensi terukur (`POLL_CONCURRENCY`), timeout adaptif (`POLL_TIMEOUT_SECS`), ukuran batch klaim dinamis (`POLL_BATCH_SIZE`), telemetri atomik bebas-kunci (`polls_attempted`, `polls_succeeded`, `polls_timed_out`, `polls_failed`, `retries_scheduled`, `recoveries`, `in_flight`), serta helper murni transisi `SOFT`/`HARD`/`OK` dan `UP`/`DOWN`/`UNREACHABLE` tanpa ketergantungan Nagios.
- **Skema revisi 19 (`src/migration_19.sql`, `src/claim.sql`, `src/management.rs`)**: menambahkan kolom `consecutive_failures` beserta `last_poll_error` pada `monitored_hosts` plus indeks antrean retry parsial, memparametrisasi ukuran batch dan interval dasar pada `src/claim.sql`, menerapkan retry backoff eksponensial + jitter per host saat gagal, dan pemulihan otomatis (`consecutive_failures = 0`) begitu target kembali sehat.
- **Endpoint & tampilan Scheduler UI (`src/ultimate.rs`, `web/index.html`)**: endpoint `GET /api/ultimate/scheduler` dan modal **Scheduler** di sidebar Monitor menampilkan profil aktif, counter polling real-time, ringkasan state machine Host/Service, serta daftar host dalam antrean retry/backoff.
- **Simulator 5.000 host & uji upgrade (`scripts/simulate-production.py`, `scripts/smoke.py`, `scripts/test-upgrade.py`)**: mode `--scheduler-5000` untuk menguji 5.000 host batch ingest, transisi `SOFT -> HARD -> OK`, dependensi parent `DOWN` -> `UNREACHABLE`, Tahap 7 pada `smoke.py`, dan baseline `v5.0.0` ke skema revisi 19.

## v5.0.0 · Setup, Aturan SNMP, Service Discovery, Pending Changes, dan Kompatibilitas Checkmk Raw

- **Skema revisi 18 (`src/migration_18.sql`)**: menambahkan tabel `snmp_rules` (aturan profil OID SNMPv2c/v3 per site dan pola host) serta `pending_changes` (antrean aktivasi dan pembatalan perubahan Setup yang diaudit).
- **API Setup, Discovery, dan Kompatibilitas (`src/ultimate.rs`, `src/bin/server.rs`)**: endpoint `GET /api/ultimate/changes`, `POST /api/ultimate/changes/activate` (aktivasi atomik disertai pencatatan `access_audit`), `POST /api/ultimate/changes/discard`, CRUD aturan SNMP (`/api/ultimate/snmp-rules`), discovery layanan per host (`POST /api/ultimate/hosts/{id}/discover` dengan klasifikasi `Monitored`, `Undecided`, dan `Vanished`), serta uji parsing keluaran mentah Checkmk Raw (`POST /api/ultimate/checkmk/test`) tanpa menulis ke database.
- **Antarmuka Setup di `web/index.html`**: tombol sidebar **Pending changes** (lengkap dengan badge jumlah tertunda serta aksi Aktifkan/Batalkan), **SNMP rules**, **Checkmk compat**, serta tombol **Service Discovery** langsung di tampilan `Services of Host`.
- **Validasi upgrade & paket rilis `5.0.0`**: perluasan Tahap 6 pada `scripts/smoke.py`, baseline upgrade `v4.0.0` ke skema revisi 18 di `scripts/test-upgrade.py`, serta penyelarasan versi `5.0.0` pada `.msi`, `.deb`, `.rpm`, dan `.apk` signed.

## v4.0.0 · GHCR Auto-Update, Rollup Multi-Tier, Rollout Gelombang, Adaptor Checkmk/Prometheus/OTel, dan Pengukur Biaya Modul

- **Publish Container GHCR & Auto-Update Server Tanpa Kompilasi (`.github/workflows/ghcr.yml`, `compose.ghcr.yaml`, `scripts/auto-update.sh`, `scripts/restore-backup.sh`)**: pipeline otomatis mem-build dan menerbitkan image Docker `ghcr.io/dot-dodik/antihwmonitoring` non-root (`UID 10001`), dilengkapi overlay `compose.ghcr.yaml`, pencadangan `pg_dump` otomatis pra-upgrade, cron 30 menit (`--install-cron`), verifikasi `/healthz`, dan rollback otomatis.
- **Skema revisi 17 (`src/migration_17.sql`)**: penambahan tabel agregasi bertingkat `samples_5m` (retensi 14 hari) dan `samples_daily` (retensi hingga 1465 hari) bersama `samples_hourly`, serta kampanye distribusi bertahap `rollout_campaigns` dan `rollout_hosts` dengan penghentian otomatis (`max_failure_pct`) dan pemulihan revisi host (`POST /api/ultimate/rollouts/{id}/report`).
- **Batch ingest & adaptor lintas protokol (`src/compat.rs`)**: endpoint `POST /api/ingest/batch` (hingga 100 laporan dalam batas 256 KiB), adaptor teks agen Checkmk Raw (`POST /api/ingest/checkmk` dan pull target `cmk:IP:PORT`), Prometheus text exposition (`POST /api/ingest/prometheus`), serta OTLP/HTTP JSON (`POST /api/ingest/otel`) dengan korelasi inventaris idempoten agar sinkronisasi cloud/aplikasi tidak menggandakan host.
- **Penjadwal pull acak & cepat pulih (`src/claim.sql`, `src/management.rs`)**: sebaran jitter penjadwalan (`55 + (h.id % 11)` detik) untuk mencegah lonjakan serentak serta percepatan retry 15 detik saat target gagal merespons.
- **Telemetri penyimpanan, kepatuhan, dan skrip validasi (`src/ultimate.rs`, `scripts/verify-addon-parity.py`, `scripts/benchmark-modules.py`)**: endpoint `GET /api/ultimate/storage`, `GET /api/ultimate/compliance`, fitur toggle `ENABLE_ROLLUPS`/`ENABLE_NOC_WORKER`, skrip verifikasi paritas `AddOn-cmk-Rust` otomatis di CI, simulator `operator-1000` (1.000 host / 22.000 layanan via batch), perbaikan inisialisasi `Snapshot.inventory` pada `src/snmp.rs`, `src/bin/plugins.rs`, dan `android/bridge.rs`, serta baseline upgrade `v3.0.0` di `scripts/test-upgrade.py`.

## v3.0.0 · Antarmuka Checkmk Ultimate, State Machine Host/Service, dan Installer Agen Native

- **Skema revisi 16 (`src/migration_16.sql`) dan state machine Nagios-compatible**: memisahkan status host (`0` `UP`, `1` `DOWN`, `2` `UNREACHABLE` berdasar `parent_host`) dari status layanan (`0` `OK`, `1` `WARN`, `2` `CRIT`, `3` `UNKNOWN`), menambahkan transisi `SOFT` ke `HARD` (`max_attempts` `1..10`) pada `src/report.sql`, peredaman notifikasi selama jendela `downtimes`, masa berlaku ACK (`ack_expires_at`), serta tabel agregasi per jam `samples_hourly`.
- **Modul Backend Checkmk Ultimate (`src/ultimate.rs`)**: endpoint `GET /api/ultimate/hosts` (filter, sort, dan paginasi di PostgreSQL + ringkasan cache terbatas 2 detik), `GET /api/ultimate/hosts/{id}/services` (layanan + pohon inventaris HW/SW), `GET /api/ultimate/checks/{id}/series` (rentang `1h` hingga `365d` memakai `samples` dan `samples_hourly`), `GET /api/ultimate/search` tersaring RBAC, `saved_views` per pengguna, dan `POST /api/ultimate/bulk/preview` + `apply` dengan idempotency key (`bulk_operations`).
- **Antarmuka web `web/index.html` berorientasi Checkmk Ultimate**: sidebar kiri (`Monitor`, `Setup`, `Customize`), pencarian global, panel kanan Tactical Overview collapsible, breadcrumb dengan pemulihan filter/halaman/posisi scroll, alur penuh `All Hosts -> Services of Host -> Detail & Grafik multi-rentang`, tab pohon inventaris HW/SW, serta dialog pratinjau/eksekusi ACK massal dan downtime.
- **Paket agen native siap pasang ala `cmkagent-rust`**: `src/bin/win_service.rs` + `.cargo/config.toml` (static CRT bebas `VCRUNTIME140.dll`, Windows Service SCM `AntiHWmonitoringAgent`, dialog setup GUI Win32, serta CLI `configure`), definisi WiX `installers/wix/hwmonitoring-agent.wxs` menghasilkan `.msi` dengan wizard maupun silent `msiexec /qn`, paket Linux `.deb` dan `.rpm` dengan `postinst`/`prerm` systemd + `/etc/hwmonitoring/agent.env`, serta penandatanganan APK Android siap pasang di CI dan rilis.
- **Simulator replika produksi dan perluasan uji**: penambahan `scripts/simulate-production.py` (`--self-test` mereplikasi 68 host `24 UP / 44 DOWN` dan 1.515 layanan `1.339 OK / 68 WARN / 98 CRIT / 10 UNKNOWN` lengkap latensi API `<200 ms` p95),Stage 4 pada `scripts/smoke.py`, uji DOM Ultimate pada `tests/dashboard.cjs`, serta baseline `v2.1.0` pada `scripts/test-upgrade.py`.

## v2.1.0 · Integrasi native NOC Command Center & Excel Exporter

- Penggabungan penuh fitur `AddOn-cmk-Rust` ke dalam satu biner `server` di port `8080` berbasis PostgreSQL 16 tanpa container Docker terpisah, tanpa Apache CGI, dan tanpa tambahan dependensi crate di `Cargo.toml` / `Cargo.lock`.
- Penambahan engine `.xlsx` OOXML Rust standar murni di `src/xlsx.rs` (PKZIP + CRC-32 IEEE + multi-sheet styled workbook + DrawingML `LineChart` native) serta modul ekspor historis `src/exporter.rs` (`/export`, `/api/export/catalog`, `/api/export/compare`, `/api/export/download`) dengan 14 preset rentang waktu dan retensi sampel terkonfigurasi lewat `SAMPLES_RETENTION_DAYS` (bawaan 30 hari, maks 1465 hari).
- Penambahan `src/noc.rs` (`/noc`, `/api/noc/*`) mencakup klasifikasi perangkat `INFRA` 24x7 vs `ENDPOINT`, kartu telemetri 5 kolom, One-Click Acknowledge, `Cardbook` kontak PIC/IT Ops/Atasan per host, worker eskalasi berbasis advisory lock PostgreSQL HA (`pg_try_advisory_lock(78462003)`), penjadwalan jam harian (`WIB`/`WITA`/`WIT`), serta pengirim SMTP, Telegram Bot, dan WhatsApp Webhook via `curl` TLS tervalidasi.
- Penambahan skema migrasi revisi 15 (`noc_settings`, `noc_contacts`, `noc_alert_state`, `noc_schedule_fired`, `noc_logs`), perluasan audit `access_audit` untuk permintaan `DELETE`, dan perluasan `scripts/smoke.py` serta `tests/dashboard.cjs` untuk menguji `.xlsx` beserta grafik XML dan RBAC endpoint NOC.
- Penyelarasan identitas rilis `2.1.0` di seluruh crate, lockfile, Docker Compose, Android (`versionCode 20100`), dan `scripts/release-check.py`.

## v2.0.0 · Hardening, Per Host UI, dan gerbang rilis

- Penyelarasan identitas rilis `2.0.0` di seluruh crate, lockfile, Docker Compose, Android (`versionCode 20001`), gerbang `scripts/release-check.py`, `RELEASE.md`, dan uji upgrade multi-baseline `v1.0.0` serta `v1.8.0` pada `scripts/test-upgrade.py`.
- Penambahan workflow signing Android terisolasi (`.github/workflows/android-release.yml` dan `android/SIGNING.md`), mirror resmi Maven Central milik Google di `android/settings.gradle`, serta pengaktifan cache Gradle di CI/Release.
- Tampilan kartu **Per Host** pada dashboard utama `web/index.html` dengan status terburuk per host, ringkasan metrik, dan tautan langsung ke detail SLA/grafik/ACK.
- Perbandingan bearer token untuk admin, operator, viewer, agen push, dan agen pull kini memakai `rustmon::secret_eq` (constant-time).
- Penambahan `HOST_TOKENS` (`site/host=token,...`) untuk mengikat otorisasi push per host secara terpisah dari `AGENT_TOKEN` bersama.
- Rate limiter sliding-window di `POST /api/login`: maksimal 5 kegagalan dalam 60 detik per pengguna terdaftar dan maksimal 20 kegagalan dalam 60 detik untuk nama pengguna tidak dikenal.
- Pemisahan feature Cargo `agent` dan `server` di `Cargo.toml` sehingga build biner `agent` tidak mengompilasi `tokio-postgres` maupun `ldap3`.
- Pool koneksi baca `Readers` (`DB_READERS`, default 2 pada mode server/central dan 1 pada worker) untuk query dashboard, detail, sesi LDAP, dan audit log.
- Migrasi skema bertahap via `MIGRATIONS` (revisi 13 ke revisi 14 menambah indeks parsial `checks_active_scope`).
- Pembacaan penggunaan blok dan inode filesystem `/` secara native melalui syscall `statvfs` pada Linux `x86_64` GNU dengan fallback ke `df`.
- Supervisor `catch_unwind` pada thread `push_loop` mode `hybrid`, pembersihan berkas `.tmp` usang di `Buffer::save`, serta penambahan `StateDirectory=hwmonitoring` pada `hwmonitoring-agent.service`.
- Penambahan header keamanan respons HTML pada `/`, pembatas protokol `--proto` dan `--max-redirs 0` pada `curl` webhook, graceful shutdown `SIGTERM`/`SIGINT`, serta logging JSON terstruktur via `rustmon::log_event`.
- Pinning SHA penuh untuk seluruh action di `.github/workflows/*.yml`, konfigurasi `.gitattributes`, dan pemisahan panduan terkini di `README.md`.

## v1.9.0 · Uji ketahanan terisolasi

- Pengujian `scripts/endurance.py` mendukung mode `smoke` (100 host, 12 detik) dan `24h` (10.000 host, 720 putaran per 120 detik) di lingkungan loopback terisolasi.
- Penambahan pemeriksa bukti log `scripts/verify-endurance.py` dan uji regresi peningkatan skema dari v1.0 (`scripts/test-upgrade.py`).

## v1.8.0 · Validasi agen dan pemulihan koneksi

- Uji pemulihan koneksi `scripts/test-agent-recovery.py` memverifikasi antrean offline JSON v1 dan v2 lintas restart proses.
- Agen Android menahan hingga 120 laporan di memori saat aktivitas berlangsung dan melakukan replay ke `/api/replay`.

## v1.7.0 · Replikasi dan failover PostgreSQL

- Penambahan overlay `compose.db-ha.yaml` dengan `CLUSTER_DATABASE_URL` untuk klaster PostgreSQL multi-alamat memakai `TargetSessionAttrs::ReadWrite`.
- Pengujian failover terencana via `scripts/test-db-failover.sh`.

## v1.6.0 · Masalah dan laporan SLA per layanan

- Filter tombol **Masalah** dan tampilan kartu responsif pada layar hingga 650 piksel.
- Perhitungan SLA 24 jam pada `GET /api/checks/{id}` memisahkan durasi tersedia (`OK` dan `WARN`), gangguan (`CRIT`), dan cakupan terukur.

## v1.5.0 · Paket agen

- Penambahan `scripts/package-agent.py` serta workflow rilis untuk paket DEB Linux amd64, ZIP Windows x64, dan APK Android ARM64 tanpa tanda tangan beserta checksum SHA-256.

## v1.4.0 · Uptime perangkat lab melalui SNMPv3

- Pembacaan `sysUpTime.0` SNMPv3 (`authPriv`) pada alamat IPv4 privat atau loopback melalui `snmpget` dengan konfigurasi di `/run/hwmonitoring/snmp/<site>/<host>/snmp.conf`.

## v1.3.0 · Antrean notifikasi webhook

- Penambahan outbox `webhook_config` dan `webhook_queue` di PostgreSQL dengan klaim `SKIP LOCKED`, `Idempotency-Key`, serta maksimal 5 percobaan pengiriman via `curl`.

## v1.2.0 · Identitas LDAP dan audit

- Autentikasi opsional LDAPS (`LDAP_URL`, `LDAP_BASE_DN`, `LDAP_ROLES`), sesi berumur 30 menit di `directory_sessions`, serta catatan `access_audit` dengan retensi 90 hari.

## v1.1.0 · Hak akses dashboard dan API

- Pemisahan token peran opsional `VIEWER_TOKEN` dan `OPERATOR_TOKEN` di samping `ADMIN_TOKEN`.

## v1.0.0 · Benchmark sintetis 10.000 host

- Penambahan `scripts/benchmark.py` untuk menguji throughput ingest 10.000 host dengan 200.000 layanan aktif pada PostgreSQL 16 lokal.

## v0.9.0 · Ketersediaan server aplikasi

- Overlay `compose.ha.yaml` dengan dua replika API, gateway `haproxy.cfg`, pemisahan pool penulis `DB_WRITERS`, dan pemilihan pemimpin pemeliharaan via advisory lock PostgreSQL.

## v0.8.0 · Laporan, inventaris dan BI per site

- Endpoint `GET /api/reports` dan ekspor CSV inventaris dengan perlindungan formula spreadsheet.

## v0.7.0 · Distributed monitoring

- Dukungan `POLL_ROLE=central|worker` menggunakan `FOR UPDATE SKIP LOCKED` dan tabel heartbeat `poll_workers`.

## v0.6.0 · Agent Bakery dan plugin metrik

- Pembuatan profil JSON tanpa kredensial melalui `POST /api/hosts/{id}/profile` serta pembacaan metrik lokal `PLUGIN_DIR/metric-<nama>.json`.

## v0.5.0 · Aturan dan notifikasi dashboard

- Aturan ambang kustom per kombinasi site, host, service, dan satuan melalui `POST /api/checks/{id}/rule`, serta kotak masuk notifikasi `/api/notifications`.

## v0.4.0 · Hybrid dan antrean offline

- Mode agen `hybrid` (push berkala plus fallback pull) serta antrean offline lokal `BUFFER_DIR` (hingga 120 laporan) dengan pengiriman ulang ke `POST /api/replay`.

## v0.3.2 · Agen Windows

- Kolektor Windows x64 memakai Win32 API langsung (`GetSystemTimes`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExW`, `GetTickCount64`, dan `GetSystemPowerStatus`).

## v0.3.1 · Agen Linux lanjutan

- Penambahan `Uptime`, `Inodes.root`, `/proc/pressure` (PSI 60 detik), dan pemantauan unit systemd melalui `LINUX_SERVICES`.

## v0.3.0 · Shared Core dan protokol JSON v2

- Pemisahan tipe `Snapshot`, `Metric`, `Limits`, dan `Unit` di `src/protocol.rs` serta opsi kompilasi `default-features = false` untuk crate inti.
