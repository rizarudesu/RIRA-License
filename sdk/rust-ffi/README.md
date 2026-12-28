# RiraLicense for Android C and C++

Android API 23+, arm64-v8a and x86_64. The static archive uses the blocking Rust SDK. Call it on a worker thread. This package does not include a JVM bridge.

## Use a prebuilt archive

Check `sha256sum -c rile-android-v1.0.0.zip.sha256` beside the ZIP before extraction. Extract into `rile/` next to your CMakeLists.txt. For an existing JNI target named `feature`:

```cmake
add_library(rile STATIC IMPORTED)
set_target_properties(rile PROPERTIES
    IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/rile/${ANDROID_ABI}/librile.a"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/rile/include")
target_link_libraries(feature PRIVATE rile log android dl m)
target_link_options(feature PRIVATE -Wl,--exclude-libs,ALL -Wl,--no-undefined)
```

Declare `android.permission.INTERNET`. Include `rile.h`. Each `RileStr` borrows UTF-8 bytes without a trailing NUL. Serialize access to each handle, including `rile_free`.

1. Call `rile_new` with the HTTPS server base (without `/api/v1`), workspace ID, product ID and trusted Ed25519 public key. Reject NULL.
2. Call `rile_activate` once per installation with a stable installation ID. Provide `RILE_TOKEN_CAPACITY` bytes and save only the returned length, encrypted using Android Keystore. Do not log keys or tokens.
3. Use `rile_info` for signed license details and `rile_check` for a specific entitlement. Neither replaces server authorization. A bound device alone does not prove token possession. The sample premium backend requires signed v2 `deviceActivation.proofVerified` and rejects incompatible servers.
4. Before uninstalling or moving devices, call `rile_deactivate` with the saved token. Clear it only on `RILE_OK`. If client deactivation is disabled or the token is lost, contact the administrator. Uninstalling does not release a slot.
5. Call `rile_free` once per handle.

```c
#include "rile.h"

int get_slots(RileClient *client, RileStr key, RileStr device, RileStr token,
              RileLicenseInfo *details) {
    return rile_info(client, key, device, token, details);
}

int release_slot(RileClient *client, RileStr key, RileStr device, RileStr token) {
    return rile_deactivate(client, key, device, token);
}
```

Read `activations_used`, `activations_max` (0 means unlimited) and `expires_at` (empty if absent) only on success. Do not use license expiry as the signed response lifetime.

## Return codes

Only `RILE_OK` means success. Never grant access on error. Test for nonzero rather than equality to `RILE_ERROR`.

| Code | Meaning |
| --- | --- |
| `RILE_INVALID_ARGUMENT`, `RILE_BUFFER_TOO_SMALL` | Fix inputs before retrying. |
| `RILE_TRANSPORT`, `RILE_API` | Request failed or server returned an error. |
| `RILE_CONFLICT`, `RILE_FORBIDDEN` | HTTP 409 (e.g. full slots) or 403 (e.g. policy denial). |
| `RILE_INVALID_RESPONSE` | Invalid payload, signature or request binding. |
| `RILE_DENIED`, `RILE_UNBOUND`, `RILE_NO_ENTITLEMENT` | Request denied, device not bound, or feature not granted. |
| `RILE_NO_TOKEN` | No activation token issued. Preserve any existing token. |
| `RILE_ERROR` | Internal failure. |

## Build from source

From `sdk/rust-ffi` in the repository, run `cargo test --locked` then `python3 -I package-android.py` in a shell without secrets. Requires Python 3.9+, Rust 1.88+ with rust-docs, targets `aarch64-linux-android` and `x86_64-linux-android`, cargo-ndk, NDK r28 (`ANDROID_NDK_HOME`), CMake and Ninja. The ZIP and SHA-256 file are written to the Cargo target directory. See `examples/android-ndk/README.id.md` in the repository for Java/JNI integration.
