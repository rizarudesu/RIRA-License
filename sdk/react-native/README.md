# @riralicense/react-native

React Native and Expo client for RiraLicense. Use a runtime with BigInt, fetch and AbortController. Ed25519 verification runs in JavaScript. The package shares the TypeScript client's protocol code at build time.

## Install from source

From the repository root, keep `sdk/js` alongside `sdk/react-native` during the build.

```sh
cd sdk/react-native
bun install --frozen-lockfile
bun run build
npm pack
```

Install the resulting tarball in your app with `npm install /path/to/riralicense-react-native-1.0.0.tgz`. The app does not need the sibling SDK source.

## Validate on mobile

For Expo, run `npx expo install expo-crypto` and supply [Crypto.getRandomValues](https://docs.expo.dev/versions/latest/sdk/crypto/#cryptogetrandomvaluestypedarray). In a bare app with a secure global `crypto.getRandomValues`, omit the Expo import and option. Otherwise install a native random provider such as `react-native-get-random-values` and import it at app startup.

```ts
import * as Crypto from 'expo-crypto';
import { RiraLicense } from '@riralicense/react-native';

const client = new RiraLicense({
  baseUrl: 'https://license.example.com',
  productId: '33333333-3333-4333-8333-333333333333',
  workspaceId: '22222222-2222-4222-8222-222222222222',
  publicKey: pinnedWorkspaceKey,
  getRandomValues: bytes => Crypto.getRandomValues(bytes)
});

const device = { licenseKey, deviceFingerprint: installationId };
const result = await client.validate({ ...device, activationToken: savedToken });
if (result.activationToken) await saveToken(result.activationToken);
const canExport = result.valid && client.hasEntitlement(result, 'pro_export');
```

Use a stable app-specific installation ID and store each new activation token in Keychain or Keystore. The client caches it in memory. Keep the saved value when a later response omits it. Use `client.activate(device)` for an explicit bind, `autoActivate: false` for read-only validation, and `client.deactivate({ ...device, activationToken: savedToken })` to release a slot. Delete the saved token after successful deactivation.

Use `client.getPublicKey()` for discovery and pin the trusted PEM, base64 SPKI or raw public key in the app. Online validation checks signed v2 claims automatically when a key is configured. Without a key, validation relies on the HTTPS response. Keep API keys and webhook secrets on the server.

```ts
const grant = await client.verifyOfflineToken(licFileContents, device);
const claims = await client.verifyValidationToken(savedValidationToken);
```

Offline verification accepts a signed token or the complete JSON file. Supply `checkClock` to enforce your own rollback policy. For legacy validation tokens only, set `strictV2: false`.
