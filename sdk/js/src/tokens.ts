// SPDX-License-Identifier: MIT
//
// RiraLicense — Official JS/TS SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

import { RiraLicenseError } from './types.js';

export const OFFLINE_GRANT_PREFIX = 'rira_lic_v1';
export const VALIDATION_TOKEN_PREFIX = 'rira_val_v1';
export const VALIDATION_TOKEN_PREFIX_V2 = 'rira_val_v2';

export interface VerifiedSignedToken<T> {
	prefix: string;
	payload: T;
}

// ASN.1 SPKI DER header for Ed25519 (OID 1.3.101.112)
export const ED25519_SPKI_PREFIX = new Uint8Array([
	0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
]);

// React Native supplies byte codecs and a verifier independent of browser globals.
export async function verifyEncodedToken<T>(
	expectedPrefixes: string | readonly string[],
	token: string,
	decode: (encoded: string) => Uint8Array,
	decodeText: (bytes: Uint8Array) => string,
	verify: (signature: Uint8Array, payload: Uint8Array) => boolean | Promise<boolean>
): Promise<VerifiedSignedToken<T>> {
	const allowed = Array.isArray(expectedPrefixes) ? expectedPrefixes : [expectedPrefixes];
	const parts = token.trim().split('.');
	if (parts.length !== 3 || !allowed.includes(parts[0]!)) {
		throw new RiraLicenseError(`Invalid token format (expected ${allowed.join(' or ')})`);
	}

	let payloadBytes: Uint8Array;
	let sigBytes: Uint8Array;
	try {
		payloadBytes = decode(parts[1]!);
		sigBytes = decode(parts[2]!);
	} catch {
		throw new RiraLicenseError('Invalid base64url encoding in signed token');
	}

	if (sigBytes.length !== 64) {
		throw new RiraLicenseError('Invalid Ed25519 signature length');
	}

	const valid = await verify(sigBytes, payloadBytes);
	if (!valid) {
		throw new RiraLicenseError('Invalid Ed25519 cryptographic signature');
	}

	try {
		const decoded = decodeText(payloadBytes);
		return {
			prefix: parts[0]!,
			payload: JSON.parse(decoded) as T
		};
	} catch {
		throw new RiraLicenseError('Invalid JSON payload inside signed token');
	}
}
