# Penandatanganan Android yang stabil

Android hanya menerima pembaruan aplikasi bila `applicationId` dan sertifikat
penandatanganannya sama. Buat satu keystore produksi di mesin terisolasi,
cadangkan secara aman, dan gunakan alias serta sertifikat yang sama untuk semua
rilis. Kehilangan kunci berarti APK baru tidak dapat menimpa instalasi lama.

Jangan pernah commit keystore, private key, password, atau hasil ekspornya.
Simpan keystore sebagai secret terenkripsi `ANDROID_KEYSTORE_B64` di GitHub
environment `android-release`, bersama:

- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS`
- `ANDROID_KEY_PASSWORD`

Simpan fingerprint SHA-256 sertifikat publik sebagai environment variable
`ANDROID_CERT_SHA256`. Workflow `.github/workflows/android-release.yml`
memverifikasi fingerprint sebelum menerbitkan artifact. APK debug dan paket
Android dari CI biasa tetap unsigned dan tidak mengakses secret tersebut.
