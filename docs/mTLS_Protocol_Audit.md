# Audit Protokol mTLS Agen (`cmkagent-rust`) & Desain Integrasi

Dokumen ini mencatat hasil audit tahap **A** terhadap implementasi agen `cmkagent-rust` (sumber acuan dibekukan pada commit `3e90ea4`, modul `crates/cmkagent-core` dan `crates/cmkagent-desktop/src/tls/`) serta kontrak integrasi ke `AntiHWmonitoring`.

## 1. Versi Wire & Protokol Pull (`TCP 6556`)

| Aspek | Kontrak `cmkagent-rust` (`3e90ea4`) | Perilaku di `AntiHWmonitoring` |
|---|---|---|
| Port default | `6556/tcp` | Target `cmk-mtls:<ip>:<port>[#<uuid>]` atau `cmk:<ip>:<port>` (plain lab) |
| Deteksi wire pre-TLS | Agen mengirim tepat 2 byte ASCII `"16"` (`TLS_WIRE_ID = b"16"`) segera setelah `accept()` | Poller membaca 2 byte pertama; **wajib** sama dengan `b"16"`. Jika menerima plaintext `<<<` atau EOF/header lain, **tolak tanpa fallback ke TCP plain** |
| Versi TLS & cipher | TLS 1.2 / TLS 1.3 (`rustls` + provider `ring`) | `tokio_rustls::TlsConnector` dengan `ring` CryptoProvider |
| SNI (`ServerName`) | `ResolvesServerCertUsingSni` memetakan **UUID agen huruf kecil** (`uuid.to_ascii_lowercase()`) | Poller mengirim `ServerName` berisi UUID agen huruf kecil agar agen memilih sertifikat yang tepat |
| Sertifikat agen (server di 6556) | Leaf X.509 v3 ditandatangani Agent CA, `CN = <uuid>`, `SAN = DNSName(<uuid>)`, `EKU = serverAuth`, wajib memiliki `AuthorityKeyIdentifier` (`AKI`) dan sisa berlaku wajar | Poller memverifikasi rantai sertifikat **hanya** terhadap `RootCertStore` milik Agent CA mandiri (aktif + CA rotasi dalam jendela tumpang-tindih), menolak CA asing dan sertifikat kedaluwarsa |
| Sertifikat poller (client di 6556) | Agen menggunakan `CnNoUuidClientVerifier`: wajib ditandatangani CA tepercaya dan `CN` **bukan** UUID | Agent CA menandatangani sertifikat klien poller dengan `CN = anti-hwmon-poller` (`EKU = clientAuth`, non-UUID) |
| Framing payload terenkripsi | Setelah handshake mTLS, agen menulis prefix 3 byte `b"\x00\x00\x01"` (`HEADER_VERSION = b"\x00\x00"`, `COMPRESSION_ZLIB_HEADER = b"\x01"`) + stream **zlib** (RFC 1950/1951) | Poller memvalidasi header `\x00\x00\x01`, mendekompresi zlib dengan batas anti-zip-bomb **2 MiB (`2_097_152` byte)** + verifikasi checksum Adler-32, lalu memvalidasi akhiran `\n` dan header `<<<check_mk` sebelum parsing Checkmk |

## 2. Protokol Registrasi & Perpanjangan (`Port 8001` Configurable)

Berbeda dari Checkmk default port `8000`, receiver di `AntiHWmonitoring` dikonfigurasi melalui `AGENT_RECEIVER_BIND` (default container `0.0.0.0:8001` bila diaktifkan) dengan rantai kepercayaan **terpisah total** dari HTTPS dashboard Caddy dan CA Checkmk eksternal.

| Endpoint | Autentikasi | Payload & Validasi | Respons |
|---|---|---|---|
| `GET /{site}/check_mk/api/1.0/domain-types/internal/actions/discover-receiver/invoke` | Terbuka di jalur internal / receiver | Validasi `valid_id(site)` | Plain text angka port receiver (mis. `8001`) |
| `POST /{site}/agent-receiver/register_existing` | `Authorization: Basic base64(user:pass)` (Admin) | `{ "uuid", "csr", "host_name" }`; verifikasi host terdaftar di site, UUID valid RFC 4122, CSR PKCS#10 v1 bertanda tangan valid (`proof-of-possession`), `CSR CN == uuid`, tolak duplikasi UUID / registrasi ulang aktif | `200 OK`: `{ "root_cert", "agent_cert", "connection_mode": "pull-agent" }` |
| `POST /{site}/agent-receiver/register_existing_token` | `Authorization: CMK-TOKEN <ott>` atau `Bearer <ott>` | One-time token tersimpan sebagai hash SHA-256; wajib **belum kedaluwarsa**, **sekali pakai** (anti-replay atomik), serta `token.(site, host)` cocok persis dengan URL & `host_name` | `200 OK`: `{ "root_cert", "agent_cert", "connection_mode": "pull-agent" }` |
| `POST /{site}/agent-receiver/renew_certificate/{uuid}` | Sesi TLS dengan client certificate terverifikasi oleh Agent CA dan `CN == {uuid}` | Pastikan UUID aktif dan belum dicabut, validasi CSR baru ber-CN sama (`{uuid}`) & tanda tangan sah | `200 OK`: `{ "agent_cert" }` |

## 3. Pemetaan Identitas & Batas Waktu

- **Pemetaan identitas (`site, host <-> uuid`)**:
  - Agen didaftarkan per `(site, host_name)` ke satu `uuid` unik (UUID v4 huruf kecil).
  - Saat pull ke `cmk-mtls:<ip>:<port>` (tanpa `#<uuid>` eksplisit), poller mencocokkan `(site, host)` pada registrasi mTLS aktif untuk mendapatkan `uuid` target dan menyetelnya sebagai `ServerName` SNI + ekspektasi `CN` sertifikat agen.
- **Batas waktu operasional**:
  - Timeout koneksi + TLS handshake + pembacaan payload pull `6556`: **8 detik** (`compat.rs`).
  - Timeout handshake TLS sisi `cmkagent-rust`: **20 detik**.
  - Batas ukuran payload agen: **2 MiB (`2_097_152` byte)** setelah dekompresi; potongan baris tanpa `\n` terakhir ditolak.
  - Token registrasi (`OTT`) memiliki TTL terukur (default 15 menit, dibatasi `60..=86400` detik).

## 4. Isolasi Domain Kepercayaan

- **Agent CA mandiri**: Dibangkitkan langsung oleh `agent_ca.rs` dengan kunci ECDSA P-256 (`ring`) dan penyimpan terpisah (`AGENT_CA_DIR` dengan izin `0o700`/`0o600` pada Unix, serta kunci privat terenkripsi AES-256-GCM bila `AGENT_CA_MASTER_KEY` / passphrase backup digunakan).
- **Larangan lintas-CA**: Tidak pernah menyalin root CA Caddy (dashboard HTTPS) maupun CA Checkmk. Rotasi CA mempertahankan CA sebelumnya dalam daftar tepercaya terbatas hingga `trusted_until` sehingga agen aktif tetap berjalan sambil menerima penandatanganan baru.

## 5. Matriks Kasus Negatif Wajib Diuji (Tahap A–D)

1. **Token registrasi kedaluwarsa** -> ditolak HTTP `401`/`410`, sertifikat tidak diterbitkan.
2. **Permintaan registrasi berulang (replay OTT atau UUID/host duplikat)** -> ditolak HTTP `409`/`401`.
3. **Identitas salah / tidak cocok / CSR invalid atau dipalsukan** -> ditolak HTTP `400`/`403`/`404`.
4. **Pull mTLS 6556 terhadap agen ber-CA asing** -> handshake gagal; tidak ada fallback plain TCP.
5. **Pull mTLS 6556 terhadap sertifikat agen kedaluwarsa / salah CN / respon plain TCP** -> ditolak keras; metrik tidak masuk.
6. **Rotasi & Restore Agent CA** -> sertifikat pra-rotasi tetap tervalidasi selama jendela overlap, sertifikat baru memakai CA baru, backup terenkripsi gagal dipulihkan jika passphrase salah atau korup dan pulih utuh dengan passphrase valid.
