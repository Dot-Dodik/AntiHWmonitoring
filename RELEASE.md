# AntiHWmonitoring 0.3.1

Versi `0.3.1` menyelaraskan seluruh identitas rilis proyek ke penomoran `0.3.1` (`Cargo.toml`, `android/Cargo.toml`, `Cargo.lock`, `android/Cargo.lock`, `android/build.gradle` dengan `versionCode 100301`, `compose.yaml`, `compose.ha.yaml`, workflow CI/rilis, WiX `.msi` & `License.rtf`, judul GUI agen Windows, UI web, serta dokumentasi). Rilis ini juga membawa perbaikan batas waktu ekspor `.xlsx` sub-detik (`bd70379`), kolektor Windows kaya ala `cmkagent-rust` (`076f1bb`), serta shell navigasi terpadu Dashboard / NOC / Excel Exporter (`cf3e9ee`).

## Gerbang rilis untuk v0.3.1

- `cargo +1.88.0 fmt --check`, `cargo +1.88.0 clippy --locked --all-targets -- -D warnings`, `cargo +1.88.0 test --locked`, `cargo +1.88.0 test --manifest-path android/Cargo.toml --locked`, serta build rilis agen Windows (`target/release/agent.exe`).
- Validasi konfigurasi Compose (`compose.yaml`, `compose.ha.yaml`, `compose.db-ha.yaml`, `compose.ghcr.yaml`), `scripts/smoke.py`, `scripts/verify-addon-parity.py`, `scripts/simulate-production.py`, `tests/dashboard.cjs`, dan upgrade multi-baseline pada CI GitHub Actions.
- Pemeriksaan identitas rilis (`scripts/release-check.py 0.3.1`), `.deb`, `.rpm`, `.msi`, dan `.apk` signed.

> Catatan upgrade Windows `.msi`: Windows Installer membandingkan versi numerik `0.3.1.0 < 10.2.0.0`. Mesin yang sebelumnya sudah memasang paket `.msi` `10.2.0.0` harus menghapus instalasi MSI lama (konfigurasi di `C:\ProgramData\AntiHWmonitoring\agent.env` tetap tersimpan) atau mengganti biner `hwmonitoring-agent.exe` secara langsung sebelum menjalankan installer `0.3.1.0`.

## Gerbang operasional sebelum penghentian Checkmk

- Uji fisik `python3 scripts/endurance.py 24h` pada mesin lab terpisah (`>= 12 vCPU / 16 GiB RAM`) jika target beban melebihi batas OMV `i3-7100`.
- Eksekusi `sh scripts/preflight-cutover.sh` dan persetujuan tertulis pemilik server sebelum mengubah `notification_authority` dari `checkmk` ke `rustmon` pada tiap gelombang cutover.
