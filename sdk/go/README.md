# riralicense-go

Official zero-dependency Go client SDK for **RiraLicense** (`github.com/rizarudesu/RIRA-License/sdk/go`).

Built exclusively with the Go standard library (`net/http`, `crypto/ed25519`, `crypto/x509`, `crypto/hmac`).

## Installation

```bash
go get github.com/rizarudesu/RIRA-License/sdk/go
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	riralicense "github.com/rizarudesu/RIRA-License/sdk/go"
)

func main() {
	client, err := riralicense.New(riralicense.Config{
		BaseURL:     "https://license.example.com",
		WorkspaceID: "22222222-2222-4222-8222-222222222222", // pins workspace-isolated Ed25519 key & claims
		ProductID:   "prod_desktop_studio",
		// Required for signed rira_val_v2 verification: PEM, SPKI DER, or raw base64 from GET /api/v1/public-key?productId=...
		PublicKey:   "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA...\n-----END PUBLIC KEY-----",
		StrictV2:    true, // reject legacy rira_val_v1 tokens without workspace/product/nonce/TTL claims
	})
	if err != nil {
		log.Fatal(err)
	}

	res, err := client.Validate(context.Background(), riralicense.ValidateRequest{
		LicenseKey:        "RIRA-XXXX-XXXX-XXXX",
		DeviceFingerprint: "sha256:9f8a4b2c7d1e...",
		DeviceName:        "workstation-linux-01",
	})
	if err != nil {
		log.Fatal(err)
	}

	if res.Valid && riralicense.HasEntitlement(res.Entitlements, "pro_export") {
		fmt.Println("License valid and pro_export unlocked!")
	}
	// Persist res.ActivationToken (returned once on first device bind) so Deactivate works across restarts.
}
```

## Public Key Discovery, Activation & Deactivation

```go
// Fetch workspace public key (product UUID or slug in single-workspace community mode, or WorkspaceID).
pubKey, err := client.GetPublicKey(ctx)

// Explicit activation (returns one-time ActivationToken on initial bind — store securely on disk).
act, err := client.Activate(ctx, riralicense.ActivateRequest{
	LicenseKey:        "RIRA-XXXX-XXXX-XXXX",
	DeviceFingerprint: "sha256:9f8a4b2c7d1e...",
	DeviceName:        "workstation-linux-01",
})
savedToken := act.ActivationToken

// Read-only validation without consuming an activation slot:
autoActivate := false
check, err := client.Validate(ctx, riralicense.ValidateRequest{
	LicenseKey:        "RIRA-XXXX-XXXX-XXXX",
	DeviceFingerprint: "sha256:9f8a4b2c7d1e...",
	AutoActivate:      &autoActivate,
	ActivationToken:   savedToken,
})

// Standalone verification of a saved rira_val_v2 token (enforces StrictV2 and tokenExpiresAt freshness):
verifiedPayload, err := client.VerifyValidationToken(check.Token)

// Deactivate device (pass persisted ActivationToken if process restarted since Activate/Validate):
_, err = client.Deactivate(ctx, riralicense.DeactivateRequest{
	LicenseKey:        "RIRA-XXXX-XXXX-XXXX",
	DeviceFingerprint: "sha256:9f8a4b2c7d1e...",
	ActivationToken:   savedToken,
})
```

### Backend activation proof

For each protected operation set `ValidateRequest.RequireActivationProof: true`, pass the caller's `DeviceFingerprint` and `ActivationToken` explicitly, and leave `Nonce` empty for a fresh SDK nonce. Pin the workspace public key, workspace ID and product ID. Check `err == nil`, `result.Valid` and the required entitlement before returning protected data.

Deploy the server from this revision or later first: it must support `requireActivationProof` and sign `deviceActivation.proofVerified` in `rira_val_v2`. Earlier servers with v2 alone are insufficient. Strict validation disables auto-activation and bypasses the SDK activation cache. Missing or mismatched stored credentials are denied; a signed success without both `bound` and `proofVerified` is an SDK error. The activation token is a copyable bearer credential, not hardware attestation. Use HTTPS; the nonce binds the validation response, not the business request.

### Configuration Options
- `StrictV2`: Reject legacy `rira_val_v1` tokens and require `rira_val_v2` claims (`workspaceId`, `productId`, `nonce`, `tokenExpiresAt`).
- `ValidationMaxAge`: Maximum accepted age for legacy `rira_val_v1` tokens without `tokenExpiresAt` (default: `5m`, clock skew tolerance: `30s`).

## Offline `.lic` Verification & Webhooks

When `DeviceFingerprint` is supplied, `VerifyOfflineToken` rejects `.lic` grants that have no bound device unless `AllowUnboundDevice: true` is explicitly set. Pass `CheckClock` to enforce monotonic high-water timestamp checks against system clock rollbacks.

```go
grant, err := client.VerifyOfflineToken(licFileBytesAsString, riralicense.VerifyOfflineOptions{
	DeviceFingerprint: "sha256:9f8a4b2c7d1e...",
	// AllowUnboundDevice: false, // default: reject unbound .lic transfers
	// CheckClock: monotonicClockGuard,
})

ok := riralicense.VerifyWebhookSignature(
	webhookSecret,
	r.Header.Get("X-Rira-Timestamp"),
	rawBody,
	r.Header.Get("X-Rira-Signature"),
)
```
