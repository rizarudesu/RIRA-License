# @riralicense/sdk

Official zero-dependency TypeScript / JavaScript SDK for **RiraLicense**.

Works across **Node.js 20+**, **Bun**, **Deno**, **Cloudflare Workers**, Electron, and modern browsers using standard `fetch` and WebCrypto Ed25519 (`crypto.subtle`).

## Installation

```bash
npm install @riralicense/sdk
# or
bun add @riralicense/sdk
```

## Quick Start (Online Validation + Signed Token Verification)

```ts
import { RiraLicense } from '@riralicense/sdk';

const license = new RiraLicense({
  baseUrl: 'https://license.example.com',
  workspaceId: '22222222-2222-4222-8222-222222222222', // pins workspace-isolated Ed25519 key & claims
  productId: 'prod_desktop_studio',
  // PEM, base64 SPKI DER ("MCow..."), or raw base64 from GET /api/v1/public-key?productId=...
  publicKey: process.env.RIRA_PUBLIC_KEY,
  strictV2: true // reject legacy rira_val_v1 tokens without workspace/product/nonce/TTL claims
});

const result = await license.validate({
  licenseKey: 'RIRA-XXXX-XXXX-XXXX',
  deviceFingerprint: 'sha256:9f8a4b2c7d1e...',
  deviceName: 'workstation-linux-01'
});

if (result.valid) {
  console.log('Active entitlements:', result.entitlements);
  if (license.hasEntitlement(result, 'pro_export')) {
    // Unlock feature
  }
}
```

## Public Key Discovery, Activation & Deactivation

```ts
// Fetch workspace Ed25519 public key (scoped by workspaceId or productId)
const pub = await license.getPublicKey();

// Explicit activation — persist `act.activationToken` locally across process restarts
const act = await license.activate({
  licenseKey: 'RIRA-XXXX-XXXX-XXXX',
  deviceFingerprint: 'sha256:9f8a4b2c7d1e...',
  deviceName: 'workstation-linux-01'
});
const savedToken = act.activationToken;

// Read-only validation (autoActivate: false) with explicit nonce / activationToken
const check = await license.validate({
  licenseKey: 'RIRA-XXXX-XXXX-XXXX',
  deviceFingerprint: 'sha256:9f8a4b2c7d1e...',
  autoActivate: false,
  activationToken: savedToken
});

// Standalone verification of a signed rira_val_v2 token (enforces strictV2 & tokenExpiresAt freshness)
const claims = await license.verifyValidationToken(check.token!);

// Deactivate device — pass the persisted activationToken if the process restarted since activation
await license.deactivate({
  licenseKey: 'RIRA-XXXX-XXXX-XXXX',
  deviceFingerprint: 'sha256:9f8a4b2c7d1e...',
  activationToken: savedToken
});
```

## Offline `.lic` Grant Verification (Air-Gapped)

```ts
import fs from 'node:fs';
import { RiraLicense } from '@riralicense/sdk';

const license = new RiraLicense({
  productId: 'prod_desktop_studio',
  publicKey: `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA...
-----END PUBLIC KEY-----`
});

// Accepts either the full JSON content of `<key>.lic` or a raw `rira_lic_v1.<payload>.<sig>` token.
// Unbound `.lic` grants (no deviceFingerprint) are rejected when checking a deviceFingerprint unless `allowUnboundDevice: true`.
const licContent = fs.readFileSync('./RIRA-XXXX-XXXX-XXXX.lic', 'utf8');
const grant = await license.verifyOfflineToken(licContent, {
  deviceFingerprint: 'sha256:9f8a4b2c7d1e...'
  // checkClock: async (now) => { ... } // optional monotonic high-water mark check against clock rollback
});

console.log('Licensed customer:', grant.customerName, 'Entitlements:', grant.entitlements);
```

## Webhook Signature Verification

```ts
import { verifyWebhookSignature } from '@riralicense/sdk';

const isAuthentic = await verifyWebhookSignature(
  process.env.RIRA_WEBHOOK_SECRET!,
  request.headers.get('X-Rira-Timestamp') ?? '',
  rawBodyString,
  request.headers.get('X-Rira-Signature') ?? ''
);
```
