# Free native preview and server-authorized reports

[Panduan Android: Rust, C, dan C++](README.id.md)

This is an integration sample for an existing Android app, not a standalone APK.
`Features.preview()` runs in C++ without a network or license. `canReport()` is a
signed UI hint from the Rust SDK. It is **not** access control. `report()` calls
[the example backend](../premium-backend/main.go), which checks the current license
and activation on every request before aggregating server-only data. Replace the
sample numbers with a real server-side data source. Anything returned to a device
can be copied; local code, including Rust, can be patched.

## Build (from repository root)

Use Rust 1.88+, Android NDK r28, CMake 3.22+, Ninja and API 23+. Set
`ANDROID_NDK_HOME` to the NDK version directory and put CMake and Ninja on PATH.
Run build tools in a shell without secrets (cargo-ndk can dump its environment on panic).

```sh
cargo install cargo-ndk --locked
rustup target add aarch64-linux-android x86_64-linux-android
(cd sdk/rust-ffi && cargo ndk -t arm64-v8a -t x86_64 --platform 23 build --release --locked)
out=$(mktemp -d)
for abi in arm64-v8a x86_64; do
  cmake -S examples/android-ndk -B "$out/$abi" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-23 -DCMAKE_BUILD_TYPE=Release
  cmake --build "$out/$abi"
done
```

Copy each `$out/<abi>/libfeature.so` into `app/src/main/jniLibs/<abi>/` or use
this CMake project via Gradle `externalNativeBuild`, not both. Copy `Features.java`
to `app/src/main/java/demo/`, enable Java 8+, add `android.permission.INTERNET`
to the manifest and keep `demo.Features` and its native methods when shrinking
(`-keep class demo.Features { *; }`). Exclude `demo.rile.activation.xml` from
shared preference backup and device transfer: Android Keystore keys do not migrate.

## Run

1. Deploy the server with `requireActivationProof` support from this revision.
   Configure a product with a finite activation limit and grant `premium.report`
   only to paid licenses. Obtain the workspace Ed25519 public key out of band.
2. In `examples/premium-backend`, set `RILE_URL` (HTTPS base, without `/api/v1`),
   `RILE_WORKSPACE`, `RILE_PRODUCT` (IDs), `RILE_PUBLIC_KEY` (base64), `TLS_CERT`
   and `TLS_KEY` (server certificate chain and private key paths). Run `go run .`.
   Use certificates trusted by the Android client and the Rust SDK. The backend
   requires signed v2 `deviceActivation.proofVerified`; older servers fail closed.
3. Pass matching build-time constants and a trusted HTTPS report URL. Run this
   sequence on a background thread, never block the UI on `get()`:

```java
String preview = Features.preview(); // no setup required
try (Features features = new Features(context, BASE, WORKSPACE, PRODUCT, PUBLIC_KEY,
        new URL("https://reports.example.org:8443/report"))) {
    if (firstActivation) features.activate(licenseKey).get();
    if (features.canReport(licenseKey).get()) {
        long total = features.report(licenseKey).get();
    }
}
```

Handle failed futures as unavailable premium access, keeping preview available.
This sample stores one activation per installation. Use the same license string
on subsequent launches. The token is issued only on a new binding; reset a lost
binding administratively before activating again. Never log request bodies or
put license keys into the APK. Keystore protects storage, not replay of stolen
credentials. The installation UUID is not hardware attestation. A validation
nonce binds a signed response, not the business operation itself.

## Verify

Run `go -C examples/premium-backend test ./...` for a TLS mock licensing service
with real Ed25519 signatures. On a supported emulator verify preview offline,
then activate a test license and call `report()` directly without `canReport()`.
Expect rejection without the entitlement, success with it, and rejection after
revocation or loss of network. Do not cache a successful report as authorization.
