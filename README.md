# AntiHWmonitoring · RustMon 10.1.3

![RustMon](https://img.shields.io/badge/RustMon-v10.1.3%20%7C%20Rust%201.88%2B-dea584?style=for-the-badge&logo=rust&logoColor=black)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%20%7C%20HA%20Ready-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Debian%20%7C%20Ubuntu%20%7C%20RHEL-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![Windows](https://img.shields.io/badge/Windows-MSI%20Service%20%26%20x64-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Android](https://img.shields.io/badge/Android%20ARM64-Signed%20APK%20v10.1.3-3DDC84?style=for-the-badge&logo=android&logoColor=black)
![Docker](https://img.shields.io/badge/Docker-Compose%20%26%20HAProxy-2496ED?style=for-the-badge&logo=docker&logoColor=white)

Platform pemantauan infrastruktur ringan berbasis Rust, PostgreSQL 16, dan satu biner `server` yang menyatukan dashboard operasional bergaya Checkmk Raw (`/`), NOC Command Center (`/noc`), serta Historical Excel Exporter (`/export`) beserta agen Linux, Windows, dan Android. Implementasi independen ini berdiri sendiri di atas PostgreSQL 16 tanpa memerlukan container Checkmk terpisah.

Gunakan direktori yang berisi `compose.yaml` sebagai root proyek. Spesifikasi produk, aturan sistem lengkap, bahasa, keamanan, dan kebutuhan minimum terdokumentasi di [PRD.md](PRD.md), riwayat perubahan tiap versi di [CHANGELOG.md](CHANGELOG.md), gerbang rilis versi `10.1.3` di [RELEASE.md](RELEASE.md), serta rencana `v3.0` sampai `v10.1` di [ROADMAP.md](ROADMAP.md). Login web memakai username dan password akun lokal (`cmkadmin` otomatis dibuat saat startup dengan `ADMIN_PASSWORD` atau `ADMIN_TOKEN` dari `.env`) serta berbagi sesi cookie `HttpOnly` lintas `/`, `/noc`, dan `/export`.

## Bahasa pemrograman dan stack teknologi

| Komponen | Bahasa | Runtime dan API utama |
|---|---|---|
| Server dan Core Engine | Rust (edition 2021) | Tokio, Axum, `tokio-postgres`, `hyper`, `ldap3` (`rustls`), `serde` |
| Agen Linux (`amd64`) | Rust | Syscall `statvfs` native (`df` fallback), `/proc/stat`, `/proc/meminfo`, `/proc/pressure`, `systemctl` |
| Agen Windows (`x64`) | Rust | Win32 API via `windows-sys` (`GetSystemTimes`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExW`, `GetSystemPowerStatus`) |
| Agen Android (`ARM64`) | Java + Rust (JNI) | Android SDK 35 (`ActivityManager`, `StatFs`, `BatteryManager`, `HttpsURLConnection`) dan crate `rustmon` |
| Database dan Query | SQL (PostgreSQL 16) | Query terparameter, `FOR UPDATE SKIP LOCKED`, advisory lock, trigger outbox, partisi dan indeks parsial |
| Dashboard Web | HTML, CSS, JavaScript | Tiga halaman tertanam (`web/index.html`, `web/noc.html`, `web/export.html`) dengan grafik `<svg>`/`<canvas>` dan OOXML `.xlsx` native tanpa dependensi tambahan |
| Pengujian dan Otomasi | Python, Shell, Node.js | `scripts/*.py`, `scripts/*.sh`, `tests/dashboard.cjs` (`jsdom`), Docker Compose, HAProxy, GitHub Actions |

```mermaid
flowchart TD
    subgraph Clients["Agen dan Perangkat"]
        L["Agen Linux amd64 (statvfs, /proc, systemd)"]
        W["Agen Windows x64 (Win32 FFI)"]
        A["Agen Android ARM64 (Java + JNI Rust)"]
        S["Perangkat Lab (SNMPv3 authPriv)"]
    end

    subgraph Transport["Jalur Pengiriman"]
        PUSH["Push HTTP/HTTPS (POST /api/ingest, /api/replay)"]
        PULL["Pull & Hybrid (GET /v1/report, snmpget)"]
    end

    subgraph Core["Pusat Monitoring"]
        GW["HAProxy Gateway atau Reverse Proxy HTTPS"]
        API["RustMon Server / Poller Worker"]
        DB["PostgreSQL 16 (Readers & Writers Pool)"]
        WH["Webhook Outbox (curl)"]
    end

    L --> PUSH
    W --> PUSH
    A --> PUSH
    L --> PULL
    W --> PULL
    S --> PULL
    PUSH --> GW
    GW --> API
    PULL --> API
    API --> DB
    API --> WH
```

## Instalasi dari awal ke container (Ubuntu Server dan OpenMediaVault)

Prasyarat umum adalah mesin x86_64 dengan Git, OpenSSL, Docker Engine, dan plugin Compose v2 (`docker compose`). Skrip `scripts/init.sh` membuat `.env` berizin `0600` berisi token acak dan tidak menimpa berkas yang sudah ada. Jangan memasukkan `.env`, dump database, sertifikat privat, atau token ke Git. Jika volume database sudah terinisialisasi, mengubah `DB_PASSWORD` di `.env` saja tidak mengganti kata sandi di PostgreSQL.

Secara bawaan `BIND_IP` terikat ke `127.0.0.1` (`PORT=8080`). Untuk server LAN tanpa tampilan desktop, atur `BIND_IP=0.0.0.0` (atau IP LAN server tersebut) di `.env`, atau pertahankan `127.0.0.1` di belakang reverse proxy HTTPS. Jangan membuka endpoint HTTP polos langsung ke internet.

### 1. Ubuntu Server (22.04 atau 24.04 LTS)

Langkah berikut berlaku pada instalasi Ubuntu Server baru yang belum memiliki Git maupun Docker.

1. Pasang paket dasar, repositori resmi Docker Engine, dan plugin Compose v2:

```sh
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg git openssl
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
newgrp docker
```

2. Clone repositori ke `/opt/antihwmonitoring` (karena repositori bersifat privat, gunakan SSH deploy key atau Personal Access Token GitHub saat clone):

```sh
sudo mkdir -p /opt/antihwmonitoring
sudo chown -R "$USER:$USER" /opt/antihwmonitoring
git clone https://github.com/Dot-Dodik/AntiHWmonitoring.git /opt/antihwmonitoring
cd /opt/antihwmonitoring
```

3. Buat konfigurasi awal, izinkan akses jaringan lokal bila perlu (sesuaikan subnet LAN Anda), lalu bangun dan jalankan container:

```sh
sh scripts/init.sh
printf 'BIND_IP=0.0.0.0\nSAMPLES_RETENTION_DAYS=30\n' >> .env
docker compose config --quiet
docker compose build server
docker compose up -d --wait
docker compose ps
```

4. Ambil `ADMIN_TOKEN` untuk login pertama kali, dan buka firewall `ufw` hanya dari subnet LAN jika `ufw` aktif:

```sh
grep '^ADMIN_TOKEN=' .env
sudo ufw allow from 192.168.0.0/16 to any port 8080 proto tcp
```

5. Buka `http://<IP-UBUNTU>:8080` di browser dan masuk memakai `ADMIN_TOKEN`. Laporan pertama dari container `collector` muncul dalam sekitar 15 detik. Dari bilah atas, buka **NOC** (`/noc`) untuk NOC Command Center dan Cardbook PIC, atau **Excel** (`/export`) untuk laporan historis `.xlsx`.

### 2. OpenMediaVault (OMV 6 atau OMV 7)

OpenMediaVault memakai Debian sebagai sistem dasar dan memakai port `80` (atau port custom OMV) untuk Web GUI. Letakkan direktori penyimpanan Docker maupun folder aplikasi di disk data (`/srv/dev-disk-by-uuid-...`) agar drive sistem root OMV tidak cepat penuh.

Prasyarat di Web GUI OpenMediaVault sebelum instalasi:

1. Pasang **omv-extras** dan plugin **openmediavault-compose** lewat menu `System -> Plugins`, lalu aktifkan **SSH** di `Services -> SSH`.
2. Buka `Services -> Compose -> Settings`, arahkan `Docker storage` ke folder pada disk data (misalnya `/srv/dev-disk-by-uuid-<UUID>/docker`), lalu simpan dan klik `Install Docker` jika Docker belum aktif.

#### Opsi A: Deploy via SSH OMV (disarankan untuk build awal)

1. Masuk via SSH ke OMV, cari nama folder UUID disk data di `/srv`, lalu clone repositori:

```sh
ls -d /srv/dev-disk-by-uuid-*
APP_DIR="/srv/dev-disk-by-uuid-<UUID>/appdata/antihwmonitoring"
sudo mkdir -p "$APP_DIR"
sudo chown -R "$USER:$USER" "$APP_DIR"
git clone https://github.com/Dot-Dodik/AntiHWmonitoring.git "$APP_DIR"
cd "$APP_DIR"
```

2. Buat `.env`, ganti `PORT` ke `8088` agar tidak bentrok dengan port layanan OMV lain, dan aktifkan `BIND_IP=0.0.0.0` untuk akses dari LAN:

```sh
sh scripts/init.sh
sed -i 's/^PORT=8080$/PORT=8088/' .env
printf 'BIND_IP=0.0.0.0\nSAMPLES_RETENTION_DAYS=30\n' >> .env
docker compose config --quiet
docker compose build server
docker compose up -d --wait
docker compose ps
```

3. Cek token admin dengan `grep '^ADMIN_TOKEN=' .env`, lalu buka `http://<IP-OMV>:8088`, `http://<IP-OMV>:8088/noc`, dan `http://<IP-OMV>:8088/export`.

#### Opsi B: Kelola lewat Web GUI OMV (`Services -> Compose -> Files`)

Setelah `docker compose build server` selesai membangun image `rustmon:2.1.0` dan `.env` sudah dibuat pada Opsi A:

1. Di Web GUI OMV, atur `Shared folder` pada `Services -> Compose -> Settings` agar mengarah ke folder `appdata` pada disk data Anda.
2. Buka `Services -> Compose -> Files -> Import` (atau `+ Add`), salin isi `compose.yaml` beserta variabel dari `.env` ke tab `Environment`, lalu simpan.
3. Jalankan atau hentikan stack langsung dari tombol **Up**, **Down**, **Restart**, dan **Logs** di menu `Services -> Compose -> Files`. Jika memperbarui versi nantinya, jalankan `git pull` dan `docker compose build server` lagi lewat SSH sebelum menekan **Up** di OMV GUI.

### 3. Memantau host bare-metal Ubuntu dan OMV serta cara pembaruan

Container `collector` hanya membaca `/proc/stat`, `/proc/meminfo`, dan root filesystem container. Untuk memantau suhu, inode disk nyata, status systemd, dan seluruh filesystem di server Ubuntu atau NAS OpenMediaVault secara langsung, pasang paket agen `.deb` dari halaman GitHub Releases (`v2.1.0`; jika repo masih privat, unduh berkas `.deb` lewat browser atau `gh release download v2.1.0`):

```sh
curl -fsSLO https://github.com/Dot-Dodik/AntiHWmonitoring/releases/download/v2.1.0/hwmonitoring-agent-2.1.0-linux-amd64.deb
curl -fsSLO https://github.com/Dot-Dodik/AntiHWmonitoring/releases/download/v2.1.0/hwmonitoring-agent-2.1.0-linux-amd64.deb.sha256
sha256sum -c hwmonitoring-agent-2.1.0-linux-amd64.deb.sha256
sudo dpkg -i hwmonitoring-agent-2.1.0-linux-amd64.deb
```

Isi `/etc/hwmonitoring/agent.env` (`SERVER_ADDR`, `AGENT_TOKEN` dari `.env` server, `SITE`, dan `MONITOR_HOST` unik per server), lalu aktifkan servicenya:

```sh
sudo systemctl enable --now hwmonitoring-agent
```

Untuk memperbarui container ke rilis terbaru di Ubuntu maupun OMV tanpa menghapus data volume PostgreSQL `pgdata` sekaligus mencadangkan database otomatis sebelum upgrade:

1. **Mode GHCR tanpa kompilasi Rust di server (disarankan untuk OMV `Core i3-7100`)**:

```sh
echo "UPDATE_MODE=ghcr" >> .env
sh scripts/auto-update.sh
sh scripts/auto-update.sh --install-cron
```

2. **Pemulihan database dari cadangan `.sql.gz`** jika dibutuhkan rollback manual:

```sh
sh scripts/restore-backup.sh backups/pg-YYYYMMDD-HHMMSS.sql.gz
```

3. Atau jika ingin membangun ulang langsung dari source GitHub:

```sh
git pull
nice -n 19 docker compose build server
docker compose up -d --wait
```

## Layanan yang berjalan

| Layanan | Peran |
|---|---|
| `db` | PostgreSQL 16 dengan volume `pgdata`. Tidak ada port database yang dibuka ke host |
| `server` | Biner Rust (Axum, Tokio, `tokio-postgres`) yang melayani API dan halaman web tertanam |
| `collector` | Biner agen Rust yang mengirim snapshot setiap sekitar 15 detik di jaringan internal Compose |

Kolektor di dalam container membaca `/proc/stat`, `/proc/meminfo`, serta statistik filesystem `/` yang terlihat dari lingkungan container. Untuk memantau sistem host dan unit systemd secara langsung, jalankan biner agen di mesin tujuan.

CPU, memori, dan disk memakai ambang bawaan 80% `WARN` dan 95% `CRIT`. Jika tidak ada laporan selama 180 detik, pemeriksaan berkala setiap 15 detik mengubah status menjadi `UNKNOWN` sambil mempertahankan nilai observasi terakhir. Retensi sampel dan event diatur lewat `SAMPLES_RETENTION_DAYS` (1 sampai 1465 hari, bawaan 30 hari), notifikasi 30 hari, serta log audit 90 hari, dibersihkan otomatis per jam.

## NOC Command Center dan Excel Exporter native (`/noc` dan `/export`)

Seluruh komponen operasional `AddOn-cmk-Rust` berjalan langsung di dalam proses biner `server` yang sama pada port `8080` dan memakai database PostgreSQL 16 sebagai sumber data tunggal:

- **NOC Command Center (`/noc`)**: membedakan perangkat jaringan 24x7 (`INFRA` seperti MikroTik, Ruijie, UniFi, switch, firewall, server, dan target SNMPv3) dari perangkat pengguna (`ENDPOINT` seperti PC, laptop, dan Android PDA). Kartu host 5 kolom menampilkan CPU, RAM, kesehatan SMART/disk, dan RTT, dilengkapi **Cardbook kontak** (PIC, IT Ops, Atasan) di PostgreSQL serta tema Standar, Dark, dan Wallboard.
- **Worker eskalasi & jadwal harian multi-kanal**: task latar belakang memakai PostgreSQL advisory lock (`pg_try_advisory_lock(78462003)`) agar bebas duplikasi di mode HA, lalu mengirim ringkasan harian terpisah (`WIB`, `WITA`, `WIT`) atau cooldown real-time ke **SMTP Email**, **Telegram Bot**, dan **WhatsApp Webhook** memakai `curl` TLS tanpa crate eksternal baru.
- **Historical Excel Exporter (`/export`)**: menghasilkan workbook OOXML `.xlsx` murni dari `std` Rust (`src/xlsx.rs`) hingga 8 sheet data ditambah sheet **Grafik Metrik** (hingga 8 `LineChart` Excel native), menyediakan 14 preset rentang waktu (5 menit sampai 4 tahun sesuai `SAMPLES_RETENTION_DAYS`), ekspor CSV aman injeksi formula, dan grafik `<canvas>` perbandingan multi-target.

## Model keamanan dan hak akses

Seluruh perbandingan bearer token dilakukan secara constant-time (`secret_eq`). Server memaksa token berbeda untuk tiap peran dengan panjang minimal 24 karakter ASCII (`[A-Za-z0-9_-]`).

| Variabel | Hak akses |
|---|---|
| `VIEWER_TOKEN` | Opsional. Membaca dashboard, detail service, host, worker, notifikasi, dan laporan |
| `OPERATOR_TOKEN` | Opsional. Semua izin Viewer ditambah ACK, menandai notifikasi dibaca, dan pull manual |
| `ADMIN_TOKEN` | Wajib. Semua izin Operator ditambah kelola host, discovery, aturan ambang, profil Bakery, audit, dan status delivery |
| `AGENT_TOKEN` | Wajib. Mengirim data ke `/api/ingest` dan `/api/replay` |
| `HOST_TOKENS` | Opsional (`site/host=token,...`). Mengikat token push khusus per host; host yang terdaftar menolak `AGENT_TOKEN` global |
| `PULL_TOKEN` | Wajib jika memakai agen pull HTTP. Dipakai server dan poller untuk `GET /v1/report` |

### Autentikasi LDAPS dan audit

Untuk memakai direktori LDAP di belakang reverse proxy HTTPS, isi variabel berikut pada seluruh replika server:

```dotenv
LDAP_URL=ldaps://directory.example.invalid:636
LDAP_BASE_DN=ou=people,dc=example,dc=invalid
LDAP_ROLES=andi=viewer,budi=operator,citra=admin
```

Nama pengguna hanya menerima huruf ASCII, digit, titik, garis bawah, dan tanda hubung. Server membatasi maksimal 8 bind LDAPS bersamaan dengan batas waktu 6 detik, serta menerapkan rate limiter internal per 60 detik (maksimal 5 kegagalan per akun terdaftar dan maksimal 20 kegagalan gabungan untuk nama pengguna tak dikenal). Token sesi berlaku 30 menit, disimpan di memori browser, dan hanya digest SHA-256 yang disimpan di tabel `directory_sessions`.

Setiap permintaan `POST` manajemen tercatat di tabel `access_audit` (100 entri terakhir tampil di menu **Audit** atau `GET /api/audit`) tanpa menyimpan payload form ataupun token.

## Manajemen host, discovery, dan mode transport

Pilih **Hosts -> Add host** untuk mendaftarkan atau menyunting `site`, `host`, `alias`, `mode` (`push`, `pull`, `hybrid`), dan `status` (`enabled`, `paused`, `archived`). Mode `push` juga mendaftarkan host baru secara otomatis bila token agen valid.

`CPU`, `Memory`, dan `Filesystem /` aktif secara otomatis. Service tambahan masuk sebagai `new` dan mulai direkam setelah disetujui (`Accept`) di dialog discovery. Jika service tidak muncul pada dua inventaris lengkap berturut-turut, statusnya menjadi `vanished`. Paket parsial (`complete: false`) tidak menghapus inventaris.

Pada mode **Pull** dan **Hybrid**, daftarkan target di server lewat `PULL_TARGETS` dengan format `site/host=alamat:port` yang dipisahkan koma. Penjadwal memeriksa setiap 60 detik (maksimal 32 pengambilan paralel dengan timeout 8 detik); pada mode `hybrid`, pull otomatis hanya berjalan jika push tidak masuk selama lebih dari 125 detik.

Untuk mencoba agen pull di Compose lokal:

```sh
export COMPOSE_PROFILES=pull-demo
export PULL_TARGETS=lab/pull-demo=pull-demo:9876
docker compose up -d --wait
```

## Protokol JSON v2, aturan ambang, notifikasi, dan webhook

Server menerima protokol v1 (`Report`) dan v2 (`Snapshot`) dengan batas body 16 KiB serta maksimal 67 metrik unik per laporan. Satuan yang diterima adalah `percent`, `dbm`, `celsius`, `ms`, dan `seconds`.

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

Jika `warn` lebih besar dari `crit`, nilai yang lebih rendah dianggap lebih buruk. Nilai `null` berstatus `UNKNOWN` dan tidak ditulis ke tabel `samples`. Admin dapat menimpa ambang per service langsung dari detail service di dashboard (`POST /api/checks/{id}/rule`).

Setiap transisi status service aktif masuk ke `/api/notifications`. Bila `WEBHOOK_ID` dan `WEBHOOK_URL` (HTTPS atau `http://127.0.0.1`) diisi pada semua replika, worker mengirim payload JSON dengan header `Idempotency-Key` menggunakan `curl` (tanpa proxy, tanpa redirect, dan terkunci ke protokol tujuan) hingga maksimal 5 percobaan (jeda 2, 4, 8, dan 16 detik).

## Laporan SLA, Agent Bakery, distributed poller, dan SNMPv3

Dialog detail service menyajikan SLA 24 jam berdasarkan durasi sampel berstatus (`OK` dan `WARN` dihitung tersedia, `CRIT` dihitung gangguan, `UNKNOWN` dan jeda melebihi 180 detik dikecualikan). Halaman **Laporan** (`GET /api/reports`) merangkum kesehatan per site dan menyediakan ekspor CSV inventaris dengan sanitasi awalan formula spreadsheet.

Dari **Hosts -> Agent Bakery**, Admin dapat mengunduh profil JSON tanpa token berisi `site`, `host`, `mode`, `interval` (5 sampai 120 detik), `revision`, dan daftar hingga 12 nama plugin lokal (`PLUGIN_DIR/metric-<nama>.json`, maksimal 4096 byte, umur maksimal 180 detik).

Untuk membagi beban pull antar lokasi ke satu database PostgreSQL, jalankan replika tambahan dengan `POLL_ROLE=worker`, `WORKER_ID` unik, `DATABASE_URL`, `PULL_TOKEN`, dan `PULL_TARGETS`. Pekerjaan dibagikan secara atomik menggunakan `FOR UPDATE SKIP LOCKED`, dan status worker tampil di **Hosts -> Poll workers** (`GET /api/workers`).

Server Linux dan worker juga mendukung pembacaan `sysUpTime.0` melalui SNMPv3 (`authPriv`) untuk target IPv4 privat atau loopback menggunakan format `PULL_TARGETS=lab/device=snmpv3:127.0.0.1:21161` dan berkas konfigurasi Net-SNMP read-only di `/run/hwmonitoring/snmp/<site>/<host>/snmp.conf` yang dapat dibaca UID `10001`.

## Agen Linux, Windows, dan Android

Dengan Rust 1.88+ dan Cargo, kompilasi biner agen saja tanpa dependensi server atau PostgreSQL:

```sh
cargo build --release --locked --no-default-features --features agent --bin agent
```

Pada Linux (`x86_64` GNU), agen membaca CPU dari `/proc/stat`, memori dari `/proc/meminfo`, root disk dan inode via syscall `statvfs` (dengan fallback `df`), uptime, PSI (`/proc/pressure`), serta hingga 16 unit systemd dari `LINUX_SERVICES` (misalnya `nginx.service,postgresql.service`). Unit systemd bawaan ([hwmonitoring-agent.service](hwmonitoring-agent.service)) menyertakan `DynamicUser=yes` dan `StateDirectory=hwmonitoring` sehingga `BUFFER_DIR=/var/lib/hwmonitoring` siap dipakai untuk antrean offline hingga 120 laporan dan replay ke `POST /api/replay`.

Untuk melihat hasil pembacaan lokal tanpa mengirim ke server:

```sh
SITE=Jakarta MONITOR_HOST=db-01 target/release/agent --print-report
```

Pada Windows x64, agen membaca metrik CPU, memori, volume tetap, uptime, dan baterai langsung lewat Win32 API tanpa PowerShell atau WMI, serta menyertakan mode Windows Service (`AntiHWmonitoringAgent`), static CRT (tanpa perlu VCRUNTIME140), dan dialog konfigurasi grafis. Untuk aplikasi Android ARM64 (Android 8+), lihat panduan build dan batasan di [android/README.md](android/README.md).

Paket installer siap pakai meliputi Windows `.msi` (Wizard GUI maupun silent CLI `msiexec /i ... /qn SERVER_ADDR=IP:PORT AGENT_TOKEN=TOKEN SITE=default`), Linux `.deb` dan `.rpm` lengkap dengan `postinst`/`prerm` systemd serta `/etc/hwmonitoring/agent.env`, dan Android `.apk` yang sudah ditandatangani. Seluruh paket beserta checksum SHA-256 dapat dibuat melalui `python3 scripts/package-agent.py <linux|windows|android>` atau diunduh dari halaman GitHub Releases (`v10.1.3`).

## Ketersediaan tinggi dan konfigurasi koneksi

Untuk dua replika API dan gateway HAProxy pada host Docker yang sama (port gateway `HA_PORT`, bawaan `8081`):

```sh
docker compose -f compose.yaml -f compose.ha.yaml up -d --build --wait
curl -fsS http://127.0.0.1:8081/healthz
```

Untuk klaster PostgreSQL eksternal yang dikelola terpisah, tambahkan `compose.db-ha.yaml` dan set `CLUSTER_DATABASE_URL` (`postgresql://USER:PASSWORD@db-a:5432,db-b:5432/rustmon`) pada jaringan terisolasi atau tunnel terenkripsi. Atur `DB_WRITERS` (1 sampai 16, bawaan 4) dan `DB_READERS` (1 sampai 16, bawaan 2 pada API dan 1 pada worker) sesuai batas koneksi PostgreSQL. Server mengeluarkan log JSON satu baris per peristiwa ke stdout/stderr dan menangani `SIGTERM`/`SIGINT` untuk graceful shutdown.

## Pengujian dan benchmark

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --no-default-features
cargo test --locked
cargo build --release --locked --no-default-features --features agent --bin agent
cargo build --release --locked --bin server
python3 scripts/release-check.py 10.1.3
```

Uji integrasi Compose, API, dan DOM (`jsdom`) pada instance uji lokal bersih:

```sh
set -a
. ./.env
set +a
sh tests/sla.sh | docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U rustmon
python3 scripts/smoke.py
npm ci --prefix tests --ignore-scripts
node tests/dashboard.cjs
```

Uji terisolasi tambahan di lingkungan Linux non-root dengan PostgreSQL 16, OpenSSL, curl, dan Net-SNMP di `PATH` mencakup `scripts/test-directory.py`, `scripts/test-delivery.py`, `scripts/test-snmp.sh`, `scripts/test-ha.sh`, `scripts/test-db-failover.sh`, `scripts/test-agent-recovery.py`, `scripts/test-workers.sh`, `scripts/benchmark.py`, `scripts/benchmark-modules.py`, `scripts/simulate-production.py --self-test`, `scripts/verify-addon-parity.py`, `scripts/endurance.py`, `scripts/test-upgrade.py`, dan `tests/endurance-evidence.py`.

## Endpoint utama

| Method | Path | Akses |
|---|---|---|
| `GET` | `/healthz` | Tanpa token, memeriksa kesiapan penulisan PostgreSQL |
| `POST` | `/api/ingest` | `AGENT_TOKEN` atau token host pada `HOST_TOKENS` |
| `POST` | `/api/replay` | `AGENT_TOKEN` atau token host pada `HOST_TOKENS`, wajib header `X-HW-Sample-Ms` |
| `POST` | `/api/login` | Publik bila `LDAP_URL` aktif, menghasilkan token sesi 30 menit |
| `POST` | `/api/logout` | Token sesi aktif |
| `GET` | `/api/dashboard` | `VIEWER_TOKEN` atau lebih tinggi |
| `GET` | `/api/checks/{id}` | `VIEWER_TOKEN` atau lebih tinggi |
| `POST` | `/api/checks/{id}/ack` | `OPERATOR_TOKEN` atau lebih tinggi |
| `POST` | `/api/checks/{id}/rule` | `ADMIN_TOKEN` |
| `GET`, `POST` | `/api/hosts`, `/api/hosts/{id}` | `GET` Viewer, `POST` Admin |
| `POST` | `/api/hosts/{id}/poll` | `OPERATOR_TOKEN` atau lebih tinggi |
| `POST` | `/api/hosts/{id}/profile`, `/api/hosts/{id}/services/{check}` | `ADMIN_TOKEN` |
| `GET` | `/api/workers`, `/api/reports`, `/api/notifications` | `VIEWER_TOKEN` atau lebih tinggi |
| `POST` | `/api/notifications/{id}/read` | `OPERATOR_TOKEN` atau lebih tinggi |
| `GET` | `/api/delivery`, `/api/audit` | `ADMIN_TOKEN` |
| `POST` | `/api/ingest/batch`, `/api/ingest/checkmk`, `/api/ingest/prometheus`, `/api/ingest/otel` | `AGENT_TOKEN` atau token host pada `HOST_TOKENS` |
| `GET` | `/api/ultimate/hosts`, `/api/ultimate/hosts/{id}/services` | `VIEWER_TOKEN` atau lebih tinggi |
| `GET` | `/api/ultimate/checks/{id}/series`, `/api/ultimate/search`, `/api/ultimate/engine`, `/api/ultimate/downtimes`, `/api/ultimate/storage`, `/api/ultimate/compliance`, `/api/ultimate/rollouts` | `VIEWER_TOKEN` atau lebih tinggi |
| `POST` | `/api/ultimate/rollouts`, `/api/ultimate/rollouts/{id}/report` | `ADMIN_TOKEN` |
| `GET`, `POST`, `DELETE` | `/api/ultimate/views`, `/api/ultimate/views/{id}` | Per pengguna terautentikasi |
| `POST` | `/api/ultimate/bulk/preview`, `/api/ultimate/bulk/apply` | `OPERATOR_TOKEN` atau `ADMIN_TOKEN` |
| `DELETE` | `/api/ultimate/downtimes/{id}` | `OPERATOR_TOKEN` atau lebih tinggi |
| `GET` | `/noc`, `/export` | Shell HTML publik dengan autentikasi sisi klien |
| `GET` | `/api/noc/overview`, `/api/noc/export`, `/api/noc/settings`, `/api/export/*` | `VIEWER_TOKEN` atau lebih tinggi |
| `POST`, `DELETE` | `/api/noc/acknowledge`, `/api/noc/contacts`, `/api/noc/send-host` | `OPERATOR_TOKEN` atau lebih tinggi |
| `POST` | `/api/noc/settings`, `/api/noc/test` | `ADMIN_TOKEN` |

## Peta kode

- `src/lib.rs`, `src/protocol.rs`, dan `src/bakery.rs` berisi tipe bersama, validasi, utilitas kalender/CSV, perbandingan token constant-time, dan logger terstruktur.
- `src/bin/server.rs`, `src/identity.rs`, `src/ingestion.rs`, `src/management.rs`, `src/rules.rs`, `src/delivery.rs`, `src/snmp.rs`, `src/noc.rs`, `src/exporter.rs`, `src/xlsx.rs`, dan `src/ultimate.rs` menangani API HTTP, LDAPS, rate limiter, pool baca/tulis PostgreSQL, state machine Host/Service, aksi massal idempoten, NOC Command Center, eskalasi alert HA, dan generator OOXML `.xlsx` native.
- `src/bin/agent.rs`, `src/bin/agent_linux.rs`, `src/bin/agent_windows.rs`, `src/bin/win_service.rs`, `src/bin/buffer.rs`, dan `src/bin/plugins.rs` menangani pengumpulan metrik, inventaris HW/SW, Windows Service SCM, dialog konfigurasi, dan antrean offline.
- `src/schema.sql` dan `src/*.sql` memuat skema dan query terparameter.
- `web/index.html`, `web/noc.html`, dan `web/export.html` menyajikan antarmuka operasional utama, NOC Command Center, dan Historical Excel Exporter.
- Empat dokumen di `docs/` merangkum desain target jangka panjang skala 10.000 host, terpisah dari skema migrasi aplikasi ini.
