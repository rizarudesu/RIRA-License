// SPDX-License-Identifier: MIT
// Run in isolation against the built package without browser or Node byte codecs.
import assert from 'node:assert/strict';
import vector from '../../testdata/tokens.json' with { type: 'json' };

for (const name of ['crypto', 'atob', 'btoa', 'TextEncoder', 'TextDecoder', 'URLSearchParams', 'Buffer']) {
	Object.defineProperty(globalThis, name, { value: undefined, configurable: true });
}

const { RiraLicense } = await import('../dist/react-native/src/index.js');
const client = new RiraLicense({
	productId: 'studio',
	publicKey: vector.raw,
	now: () => new Date('2026-11-29T10:01:00Z')
});
const grant = await client.verifyOfflineToken(vector.offline, { deviceFingerprint: 'device-01' });
assert.equal(grant.customerName, 'Zoë 王');
await assert.rejects(client.validate({ licenseKey: 'test' }), /getRandomValues/);
