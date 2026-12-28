# RiraLicense client SDKs

Choose the SDK for the part of the application that calls the license service:

- [Rust](rust/README.md) — native Rust modules, including Android JNI crates.
- [C and C++](rust-ffi/README.md) — static Android library with a C ABI. See [Java/JNI sample](../examples/android-ndk/README.md) or [panduan bahasa Indonesia](../examples/android-ndk/README.id.md).
- [Go](go/README.md) — includes server-side activation proof checks.
- [JavaScript and TypeScript](js/README.md)
- [React Native and Expo](react-native/README.md)
- [.NET](dotnet/README.md)

Use HTTPS and pin the trusted workspace public key. Keep signing keys off client devices. For protected operations, check authorization on the backend. The [report example](../examples/premium-backend/main.go) requires a server that signs `deviceActivation.proofVerified` in v2 validation responses. Older servers without that field cannot authorize reports.

SDKs are distributed under the [MIT license](LICENSE).
