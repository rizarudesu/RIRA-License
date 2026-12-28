# riralicense

[Panduan Android: Rust, C, dan C++](../../examples/android-ndk/README.id.md)

A blocking Rust client for RiraLicense. Use Rust 1.88 or later with a native build toolchain for AWS-LC. Call the network methods on a worker thread in async or GUI applications.

## Install from source

```toml
[dependencies]
riralicense = { path = "../RIRA-License/sdk/rust" }
```

## Validate and verify

```rust
use riralicense::{Client, Config, LicenseRequest, has_entitlement};

fn check(key: &str, public_key: &str, device: &str, saved_token: &str) -> riralicense::Result<Option<String>> {
    let mut client = Client::new(Config {
        base_url: "https://license.example.com".into(),
        product_id: "33333333-3333-4333-8333-333333333333".into(),
        workspace_id: "22222222-2222-4222-8222-222222222222".into(),
        public_key: public_key.into(),
        ..Config::default()
    })?;
    let request = LicenseRequest {
        license_key: key,
        device_fingerprint: device,
        activation_token: saved_token,
        ..Default::default()
    };
    let result = client.validate(request)?;
    if result.valid && has_entitlement(&result.entitlements, "pro_export") {
        // Enable export.
    }
    Ok(result.activation_token)
}
```

Pin the trusted workspace PEM, SPKI or raw base64 key. Use `client.get_public_key()` for discovery. Without a configured key, online validation relies on the HTTPS response. With a key, the client checks v2 signatures, scope, nonce and expiry automatically. Use `allow_legacy_v1: true` only for older servers.

Set `auto_activate: Some(false)` for a read-only check. Use `client.activate(request)?` to bind explicitly. Save every returned `Some(activation_token)` securely for that license and device. Pass it back after restart. The same client caches proofs until `client.deactivate(request)?` releases the slot.

```rust
let grant = client.verify_offline_token(lic_contents, riralicense::OfflineOptions {
    device_fingerprint: device,
    license_key: key,
    ..Default::default()
})?;
let claims = client.verify_validation_token(saved_validation_token)?;
```

Pass a raw token or full JSON file to offline verification. Use `check_clock` for a local rollback check. For server-side webhooks, call `riralicense::verify_webhook_signature(secret, timestamp, raw_body_bytes, signature_header)` before parsing JSON.
