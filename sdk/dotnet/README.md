# RiraLicense for .NET

Async .NET 8+ client with an optional injected `HttpClient`. The library uses Bouncy Castle for Ed25519 verification. Run the test solution with the .NET 10 SDK.

## Install from source

```sh
dotnet add reference ../RIRA-License/sdk/dotnet/RiraLicense/RiraLicense.csproj
```

To build a local NuGet package, run `dotnet pack sdk/dotnet/RiraLicense -c Release` from the repository root.

## Validate and verify

```csharp
using RiraLicense;

var client = new RiraLicenseClient(new RiraLicenseOptions
{
    BaseUrl = "https://license.example.com",
    WorkspaceId = "22222222-2222-4222-8222-222222222222",
    ProductId = "33333333-3333-4333-8333-333333333333",
    PublicKey = pinnedWorkspaceKey
});

var device = new LicenseRequest(licenseKey, installationId) { ActivationToken = savedToken };
var result = await client.ValidateAsync(device);
if (result.ActivationToken is { } proof) await SaveTokenAsync(proof);
bool canExport = result.Valid && result.HasEntitlement("pro_export");
```

Use `GetPublicKeyAsync()` for discovery. Pin the trusted PEM, base64 SPKI or raw public key to enable v2 signature, scope, freshness and nonce checks. Without a key, online validation relies on the HTTPS response. Use `AllowLegacyV1 = true` only for older servers.

Call `ActivateAsync(device)` to bind explicitly or `ValidateAsync(device with { AutoActivate = false })` to check without binding. Persist every new proof securely per license and device. The client caches it until `DeactivateAsync(device)` succeeds. After restarting, supply the saved proof with the request. All online methods accept a cancellation token. HTTP errors expose `Status`, `Code` and `Fields` on `RiraLicenseException`.

```csharp
var grant = client.VerifyOfflineToken(licFileContents, new OfflineOptions
{
    DeviceFingerprint = installationId,
    LicenseKey = licenseKey
});
var claims = client.VerifyValidationToken(savedValidationToken);
```

Offline verification accepts a raw token or the full JSON bundle. Supply `CheckClock` for a custom rollback check. Server-side webhook receivers can call `RiraLicenseClient.VerifyWebhookSignature(secret, timestamp, rawBodyBytes, signatureHeader)`.
