# Memakai RiraLicense di Android

- **Modul native Rust:** panggil crate `riralicense` langsung dari Rust. Tidak perlu C++ atau `rust-ffi`.
- **Modul C atau C++:** gunakan [rile.h](../../sdk/rust-ffi/include/rile.h) dan tautkan `librile.a` ke library JNI aplikasi.
- **Aplikasi Java/Kotlin tanpa modul native:** mulai dari [contoh C++](#contoh-c-dengan-jni). Contoh ini untuk aplikasi yang sudah ada, bukan APK mandiri.

## Persiapan

Gunakan Rust 1.88+, Android NDK r28, CMake 3.22+, Ninja dan `minSdk` 23+. Atur `ANDROID_NDK_HOME` ke direktori versi NDK dan masukkan CMake serta Ninja ke `PATH`. Jalankan build di shell tanpa kredensial karena `cargo-ndk` bisa mencetak variabel lingkungan saat gagal.

```sh
cargo install cargo-ndk --locked
rustup target add aarch64-linux-android x86_64-linux-android
```

Tambahkan `<uses-permission android:name="android.permission.INTERNET" />` di dalam `<manifest>`. Siapkan URL HTTPS server tanpa `/api/v1`, ID workspace, ID produk, dan public key Ed25519 workspace dari sumber tepercaya. Gunakan produk dengan batas aktivasi dan lisensi uji yang memiliki hak `premium.report`. Jangan masukkan private key atau kunci lisensi pengguna ke APK.

## Alur aktivasi dan cek fitur

1. Jalankan panggilan jaringan di **worker thread**, bukan UI. Buat UUID acak sekali per instalasi sebagai `device_fingerprint`. Simpan UUID sebelum aktivasi dan pakai kembali setelah aplikasi dibuka ulang.
2. Saat pengguna memasukkan kunci lisensi pertama kali, aktifkan sekali. Simpan token yang diterima sebelum melanjutkan. Ikuti [Features.java](Features.java): enkripsi token dengan kunci AES dari Android Keystore. Kecualikan `demo.rile.activation.xml` dari backup dan transfer perangkat.
3. Saat mengecek fitur, gunakan kunci lisensi, UUID, dan token yang sama. Jika cek gagal, jangan buka fitur premium. Jangan otomatis mengaktifkan ulang saat jaringan gagal. Jika token hilang, minta admin mereset ikatan perangkat karena token hanya terbit saat ikatan baru dibuat.

## Rust langsung

Misalnya crate JNI aplikasi berada di `native/` di sebelah `app/`. Tambahkan konfigurasi ini di `native/Cargo.toml`, sesuaikan `path` relatif terhadap file itu:

```toml
[lib]
name = "feature"
crate-type = ["cdylib"]

[dependencies]
riralicense = { path = "../../RiraLicense/sdk/rust" }
```

Panggil fungsi berikut dari implementasi JNI aplikasi. Ini logika lisensi, bukan ekspor JNI. Hanya simpan hasil `activate` berupa `Ok(Some(token))` yang tidak kosong. Jika hasilnya `None`, jangan timpa token lama.

```rust
use riralicense::{Client, Config, LicenseRequest, has_entitlement};

pub fn connect(url: &str, workspace: &str, product: &str, pem: &str)
    -> riralicense::Result<Client>
{
    Client::new(Config {
        base_url: url.into(), workspace_id: workspace.into(),
        product_id: product.into(), public_key: pem.into(),
        ..Config::default()
    })
}

pub fn activate(client: &mut Client, key: &str, uuid: &str)
    -> riralicense::Result<Option<String>>
{
    let result = client.activate(LicenseRequest {
        license_key: key, device_fingerprint: uuid, ..Default::default()
    })?;
    Ok(if result.activated { result.activation_token } else { None })
}

pub fn can_report(client: &mut Client, key: &str, uuid: &str, token: &str)
    -> riralicense::Result<bool>
{
    if token.trim().is_empty() { return Ok(false); }
    let result = client.validate(LicenseRequest {
        license_key: key, device_fingerprint: uuid, activation_token: token,
        auto_activate: Some(false), ..Default::default()
    })?;
    Ok(result.valid && result.device_activation.bound
        && has_entitlement(&result.entitlements, "premium.report"))
}
```

Dari `native/`, build **crate aplikasi**, bukan `sdk/rust`:

```sh
cargo ndk -t arm64-v8a -t x86_64 --platform 23 -o ../app/src/main/jniLibs build --release
```

Muat `libfeature.so` dengan `System.loadLibrary("feature")`. Nama dan tanda tangan metode `native` Java harus cocok dengan ekspor JNI yang kamu buat. Jangan kemas library C++ bernama sama jika memakai jalur Rust ini.

## C dengan API FFI

Jika sudah punya ZIP prebuilt, ikuti [panduan CMake](../../sdk/rust-ffi/README.md) tanpa memasang Rust. Gunakan konfigurasi target `rile` dari panduan itu sebagai pengganti blok impor `librile.a` di contoh.

Contoh ini menerima `RileStr` berupa pointer byte UTF-8 dan panjang **tanpa** NUL. Semua input harus tetap hidup selama pemanggilan. Jalankan operasi pada satu handle secara bergantian, termasuk saat membebaskannya.

```c
#include "rile.h"

// Panggil sekali saat aktivasi. Pemanggil menyediakan uint8_t out[RILE_TOKEN_CAPACITY].
int activate_once(RileClient *client, RileStr key, RileStr uuid,
                  uint8_t out[RILE_TOKEN_CAPACITY], size_t *written) {
    return rile_activate(client, key, uuid, out, RILE_TOKEN_CAPACITY, written);
}

// Panggil setelah membaca token dari penyimpanan aman.
int can_report(RileStr url, RileStr workspace, RileStr product, RileStr pubkey,
               RileStr key, RileStr uuid, RileStr token) {
    RileClient *client = rile_new(url, workspace, product, pubkey);
    if (!client) return 0;
    static const uint8_t name[] = "premium.report";
    RileStr flag = {name, sizeof(name) - 1};
    int allowed = rile_check(client, key, uuid, token, flag) == RILE_OK;
    rile_free(client);
    return allowed;
}
```

Untuk `activate_once`, buat `client` dengan `rile_new` seperti di `can_report`, periksa bukan `NULL`, lalu panggil `rile_free` sekali setelah selesai. Jika status `RILE_OK`, simpan tepat `*written` byte dari `out`, bukan `strlen(out)`. Saat membaca kembali, bentuk `RileStr token = {bytes, length};`.

Untuk proyek C, ikuti definisi target `rile` di [CMakeLists.txt](CMakeLists.txt). Aktifkan `LANGUAGES C` dan ganti `native.cpp` dengan sumber JNI `.c` milik aplikasi, tanpa `cxx_std_17`. Gunakan langkah build FFI berikut sebelum menjalankan CMake proyekmu.

### Cek slot dan pindah HP

```c
#include "rile.h"

int license_details(RileClient *client, RileStr key, RileStr uuid, RileStr token,
                    RileLicenseInfo *info) {
    return rile_info(client, key, uuid, token, info);
}

int unlink_device(RileClient *client, RileStr key, RileStr uuid, RileStr token) {
    return rile_deactivate(client, key, uuid, token);
}
```

Saat `license_details` mengembalikan `RILE_OK`, tampilkan `info.activations_used`, `info.activations_max` (0 = tanpa batas), dan `info.expires_at` (RFC3339, kosong jika tidak ada). Ini bukan bukti hak fitur.

Untuk pindah HP dengan batas satu slot, panggil `unlink_device` di HP A **sebelum uninstall**. Hapus token lokal hanya setelah `RILE_OK`, lalu aktifkan di HP B dengan UUID baru. Jika HP A hilang, sudah dihapus, atau kebijakan server menolak pelepasan, minta admin mencabut aktivasi lama. Uninstall saja tidak melepas slot. Fungsi ini tersedia di C/C++; untuk memanggilnya dari Java tambahkan metode JNI sendiri.

## Contoh C++ dengan JNI

[Features.java](Features.java) memanggil `Java_demo_Features_license` di [native.cpp](native.cpp). C++ memakai `std::unique_ptr` dengan `rile_free` agar handle dibebaskan saat fungsi keluar. Cabang aktivasi memanggil `rile_activate`; cabang cek memanggil `rile_check` untuk `premium.report`.

Dari root repo, build FFI Rust lalu contoh JNI C++ untuk HP ARM64 dan emulator x86_64:

```sh
(cd sdk/rust-ffi && cargo ndk -t arm64-v8a -t x86_64 --platform 23 build --release --locked)
out=$(mktemp -d)
for abi in arm64-v8a x86_64; do
  cmake -S examples/android-ndk -B "$out/$abi" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-23 -DCMAKE_BUILD_TYPE=Release
  cmake --build "$out/$abi"
done
```

Salin `$out/<abi>/libfeature.so` ke `app/src/main/jniLibs/<abi>/` untuk tiap ABI. Jangan tambahkan `externalNativeBuild` untuk library yang sama. Salin `Features.java` ke `app/src/main/java/demo/`, aktifkan Java 8+, dan gunakan aturan R8 `-keep class demo.Features { *; }`.

Ikuti [konfigurasi backend dan contoh pemanggilan Java](README.md#run). `Features.preview()` bisa dipakai offline. `features.activate(licenseKey)` menyimpan token; `features.canReport(licenseKey)` hanya menentukan tampilan tombol. Untuk mengambil laporan, panggil `features.report(licenseKey)`. [Backend](../premium-backend/main.go) wajib memeriksa hak dan bukti aktivasi setiap kali, termasuk jika aplikasi melewati `canReport()`.

## Uji integrasi

Jalankan `go -C examples/premium-backend test ./...` dari root repo. Di perangkat, uji preview offline, aktivasi online, lalu tutup dan buka aplikasi tanpa aktivasi ulang. Panggil laporan langsung: harus berhasil untuk lisensi berhak dan ditolak tanpa hak atau setelah pencabutan. Saat offline, laporan tidak tersedia tetapi preview tetap berfungsi.
