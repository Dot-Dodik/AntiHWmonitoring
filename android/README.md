# AntiHWmonitoring Android v0.3.1

Aplikasi ARM64 untuk Android 8 atau lebih baru. Antarmuka Java membaca RAM, ruang penyimpanan data aplikasi, daya, suhu baterai dan uptime. Rust memvalidasi data dan membentuk snapshot JSON v2 memakai crate induk. CPU yang tidak tersedia dihilangkan. Baterai yang tidak terbaca berstatus UNKNOWN.

## Build untuk pengujian

Gunakan Linux x86_64, JDK 17, Android SDK 35, NDK, Gradle 8.11.1 dan Rust 1.91.1. Siapkan ANDROID_HOME dan ANDROID_NDK_HOME. Dari direktori android jalankan berikut ini.

```sh
rustup target add aarch64-linux-android
cargo test --locked
sh build-native.sh
gradle --no-daemon assembleDebug
```

APK debug berada di build/outputs/apk/debug/. Jangan tambahkan file signing atau token ke repo. Build CI memeriksa isi APK tanpa mengunggah kunci atau APK.

## Uji di perangkat

1. Pasang APK debug pada perangkat uji ARM64. Isi site dan nama host unik. Tekan Pratinjau lokal dan pastikan pembacaan masuk akal tanpa koneksi ke server.
2. Gunakan HWMonitoring server v0.3.0 atau lebih baru di belakang reverse proxy HTTPS yang dipercaya perangkat. Compose bawaan hanya memakai HTTP. Jangan masukkan alamat HTTP langsung.
3. Isi alamat dasar HTTPS tanpa path dan token agen. Gunakan Kirim sekali. Pastikan server mengembalikan 204 dan Memory tampil di dashboard. Terima layanan tambahan di Hosts.
4. Aktifkan pengiriman berkala. Interval 60 detik dihitung sesudah permintaan terakhir selesai. Keluar dari tampilan untuk menghentikan jadwal. Satu permintaan aktif mungkin masih selesai.

Kolom token tidak disimpan ke disk. Mode ini hanya bekerja saat layar aplikasi aktif. Belum tersedia layanan latar belakang, pull, antrean persisten atau instalasi produksi. Gunakan identitas berbeda untuk setiap perangkat.

## Paket rilis ARM64

Setelah build-native.sh, jalankan `gradle --no-daemon assembleRelease`
lalu `python3 ../scripts/package-agent.py android` dari direktori android.
APK tanpa tanda tangan dan SHA-256 tersedia di ../target/packages.
Simpan materi penandatanganan di luar repositori. Build rilis yang dapat
ditimpa pada pembaruan berikutnya dijelaskan di `SIGNING.md`; kunci yang sama
harus dipakai untuk seluruh versi produksi.

## Antrean selama aktivitas berlangsung

Kegagalan jaringan, HTTP 408, 429 dan 5xx menahan hingga 120 laporan
dalam memori. Setelah sampel baru diterima, aplikasi mengirim ulang hingga
delapan laporan lama melalui HTTPS ke /api/replay dengan waktu asli.
Perubahan alamat, site atau host pada pengiriman berikutnya membuang antrean
lama. Sampel berusia hampir 24 jam, respons replay 400 dan 413 dibuang.
Menutup aktivitas atau membuat ulang layar dapat menghapus antrean.
