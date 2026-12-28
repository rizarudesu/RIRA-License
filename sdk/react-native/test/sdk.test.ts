// SPDX-License-Identifier: MIT
import { expect, test } from 'bun:test';
import { RiraLicense, RiraLicenseError } from '../src';
import vector from '../../testdata/tokens.json';

const options = {
	baseUrl: 'https://license.example.com/',
	productId: 'studio',
	workspaceId: '22222222-2222-4222-8222-222222222222',
	publicKey: vector.pem,
	now: () => new Date('2026-11-29T10:01:00Z')
};
const device = { licenseKey: ' rira-test-1234-5678 ', deviceFingerprint: 'device-01' };

test('verifies Go-signed grants using raw, SPKI and PEM keys and ignores unsigned bundle fields', async () => {
	for (const publicKey of [vector.raw, vector.spki, vector.pem]) {
		const client = new RiraLicense({ ...options, publicKey });
		const grant = await client.verifyOfflineToken(JSON.stringify({
			token: vector.offline, payload: { entitlements: ['admin'] }
		}), device);
		expect(grant.customerName).toBe('Zoë 王');
		expect(client.hasEntitlement(grant, 'pro_export')).toBe(true);
		expect(client.hasEntitlement(grant, 'admin')).toBe(false);
	}
});

test('enforces signature, device binding, token type and expiration', async () => {
	const client = new RiraLicense(options);
	const bad = vector.offline.replace(/\.([^.])([^.]+)$/, (_, c, rest) => '.' + (c === 'A' ? 'B' : 'A') + rest);
	await expect(client.verifyOfflineToken(bad, device)).rejects.toThrow(/signature/);
	await expect(client.verifyOfflineToken(vector.offline)).rejects.toThrow(/deviceFingerprint/);
	await expect(client.verifyOfflineToken(vector.unbound, device)).rejects.toThrow(/binding/);
	await expect(client.verifyOfflineToken(vector.offline, { ...device, now: new Date('2029-01-01') })).rejects.toThrow(/expired/);
	await expect(client.verifyOfflineToken(vector.validation.replace('rira_val_v2', 'rira_lic_v1'), device)).rejects.toThrow(/version/);
	await expect(client.verifyValidationToken(vector.legacy)).rejects.toThrow(/format/);
	const late = new RiraLicense({ ...options, now: () => new Date('2026-11-29T10:06:00Z') });
	await expect(late.verifyValidationToken(vector.validation)).rejects.toThrow(/expired/);
});

test('uses native randomness, signed claims, scoped discovery and one-time activation proof', async () => {
	const requests: { url: string; body: Record<string, unknown> }[] = [];
	const client = new RiraLicense({
		...options,
		getRandomValues: bytes => bytes.fill(1),
		fetch: async (input, init) => {
			const url = String(input);
			requests.push({ url, body: JSON.parse(String(init?.body ?? '{}')) });
			if (url.includes('/public-key?')) return Response.json({ publicKey: vector.spki });
			if (url.endsWith('/activate')) return Response.json({ activated: true, activationToken: 'proof' });
			if (url.endsWith('/deactivate')) return Response.json({ deactivated: true });
			return Response.json({ valid: true, token: vector.validation, entitlements: ['admin'] });
		}
	});
	expect((await client.getPublicKey()).publicKey).toBe(vector.spki);
	expect(requests[0].url).toEndWith('/api/v1/public-key?workspaceId=' + options.workspaceId);
	await client.activate(device);
	const result = await client.validate({ ...device, autoActivate: false });
	expect(result.entitlements).toEqual(['pro_export']);
	expect(requests[2].body).toMatchObject({
		productId: 'studio', licenseKey: 'RIRA-TEST-1234-5678', autoActivate: false,
		nonce: '01'.repeat(16), activationToken: 'proof'
	});
	await client.deactivate(device);
	expect(requests[3].body.activationToken).toBe('proof');
	await expect(client.validate({ ...device, nonce: 'different' })).rejects.toThrow(/nonce/);
	expect(requests[4].body.activationToken).toBeUndefined();
	await expect(client.validate({ ...device, productId: 'other' })).rejects.toThrow(/productId/);
});

test('preserves API error information', async () => {
	const client = new RiraLicense({
		...options,
		fetch: async () => Response.json({ error: 'no slots', code: 'LIMIT' }, { status: 409 })
	});
	await expect(client.activate(device)).rejects.toMatchObject({ status: 409, code: 'LIMIT' });
	expect(() => new RiraLicense({ publicKey: 'invalid' })).toThrow(RiraLicenseError);
});

test('pins saved validation tokens and keeps cached proofs scoped to each product', async () => {
	const other = new RiraLicense({ ...options, productId: 'other' });
	await expect(other.verifyValidationToken(vector.validation)).rejects.toThrow(/productId/);
	const legacy = new RiraLicense({ ...options, strictV2: false });
	expect((await legacy.verifyValidationToken(vector.legacy)).valid).toBe(true);

	const proofs: (string | undefined)[] = [];
	const client = new RiraLicense({
		...options,
		getRandomValues: bytes => bytes.fill(1),
		fetch: async (_input, init) => {
			proofs.push(JSON.parse(String(init?.body)).activationToken);
			return Response.json({ valid: true, token: vector.validation, activationToken: 'new-proof' });
		}
	});
	await client.validate(device);
	await expect(client.validate({ ...device, productId: 'other' })).rejects.toThrow(/productId/);
	await client.validate({ ...device, activationToken: 'explicit' });
	await client.validate(device);
	expect(proofs).toEqual([undefined, undefined, 'explicit', 'new-proof']);
});
