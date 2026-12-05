// SPDX-License-Identifier: MIT
//
// RiraLicense — Official JS/TS SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

import { RiraLicenseError } from './types';

export const OFFLINE_GRANT_PREFIX = 'rira_lic_v1';
export const VALIDATION_TOKEN_PREFIX = 'rira_val_v1';
export const VALIDATION_TOKEN_PREFIX_V2 = 'rira_val_v2';

export interface VerifiedSignedToken<T> {
	prefix: string;
	payload: T;
}

// ASN.1 SPKI DER header for Ed25519 (OID 1.3.101.112)
const ED25519_SPKI_PREFIX = new Uint8Array([
	0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
]);

export function decodeBase64(input: string): Uint8Array {
	const normalized = input.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
	const padded =
		normalized.length % 4 === 0
			? normalized
			: normalized + '='.repeat(4 - (normalized.length % 4));
	const binary = atob(padded);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		bytes[i] = binary.charCodeAt(i);
	}
	return bytes;
}

export function encodeBase64Url(bytes: Uint8Array): string {
	let binary = '';
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]!);
	}
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
	const copy = new Uint8Array(bytes.byteLength);
	copy.set(bytes);
	return copy.buffer;
}

function getSubtleCrypto(): SubtleCrypto {
	const subtle = globalThis.crypto?.subtle;
	if (!subtle) {
		throw new RiraLicenseError('WebCrypto SubtleCrypto is unavailable in this runtime');
	}
	return subtle;
}

/**
 * Parses an Ed25519 public key from PKIX PEM (`-----BEGIN PUBLIC KEY-----`),
 * base64 PKIX SPKI DER (`MCowBQYDK2VwAyEA...`), or raw 32-byte base64.
 */
export async function importEd25519PublicKey(publicKey: string): Promise<CryptoKey> {
	const trimmed = publicKey.trim();
	if (!trimmed) {
		throw new RiraLicenseError('Ed25519 public key must not be empty');
	}

	const subtle = getSubtleCrypto();
	const pemMatch = trimmed.match(/-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/);
	const body = pemMatch ? pemMatch[1]! : trimmed;

	let derOrRaw: Uint8Array;
	try {
		derOrRaw = decodeBase64(body);
	} catch {
		throw new RiraLicenseError('Invalid base64 encoding in Ed25519 public key');
	}

	if (derOrRaw.length === 32) {
		return subtle.importKey('raw', toArrayBuffer(derOrRaw), { name: 'Ed25519' }, false, ['verify']);
	}

	if (
		derOrRaw.length === 44 &&
		ED25519_SPKI_PREFIX.every((byte, idx) => derOrRaw[idx] === byte)
	) {
		return subtle.importKey('spki', toArrayBuffer(derOrRaw), { name: 'Ed25519' }, false, ['verify']);
	}

	// Fallback: try SPKI import directly in case of alternative DER encoding
	return subtle.importKey('spki', toArrayBuffer(derOrRaw), { name: 'Ed25519' }, false, ['verify']);
}

/**
 * Verifies a `<prefix>.<base64url_payload>.<base64url_signature>` Ed25519 token
 * against one or more allowed prefixes and returns `{ prefix, payload }`.
 */
export async function verifySignedTokenWithPrefix<T>(
	key: CryptoKey,
	expectedPrefixes: string | readonly string[],
	token: string
): Promise<VerifiedSignedToken<T>> {
	const allowed = Array.isArray(expectedPrefixes) ? expectedPrefixes : [expectedPrefixes];
	const parts = token.trim().split('.');
	if (parts.length !== 3 || !allowed.includes(parts[0]!)) {
		throw new RiraLicenseError(`Invalid token format (expected ${allowed.join(' or ')})`);
	}

	let payloadBytes: Uint8Array;
	let sigBytes: Uint8Array;
	try {
		payloadBytes = decodeBase64(parts[1]!);
		sigBytes = decodeBase64(parts[2]!);
	} catch {
		throw new RiraLicenseError('Invalid base64url encoding in signed token');
	}

	if (sigBytes.length !== 64) {
		throw new RiraLicenseError('Invalid Ed25519 signature length');
	}

	const subtle = getSubtleCrypto();
	const valid = await subtle.verify(
		{ name: 'Ed25519' },
		key,
		toArrayBuffer(sigBytes),
		toArrayBuffer(payloadBytes)
	);
	if (!valid) {
		throw new RiraLicenseError('Invalid Ed25519 cryptographic signature');
	}

	try {
		const decoded = new TextDecoder().decode(payloadBytes);
		return {
			prefix: parts[0]!,
			payload: JSON.parse(decoded) as T
		};
	} catch {
		throw new RiraLicenseError('Invalid JSON payload inside signed token');
	}
}

/**
 * Verifies a `<prefix>.<base64url_payload>.<base64url_signature>` Ed25519 token
 * and returns its parsed JSON payload.
 */
export async function verifySignedToken<T>(
	key: CryptoKey,
	expectedPrefix: string | readonly string[],
	token: string
): Promise<T> {
	const { payload } = await verifySignedTokenWithPrefix<T>(key, expectedPrefix, token);
	return payload;
}

/** Generates a CSPRNG hexadecimal anti-replay nonce. */
export function generateRandomNonceHex(numBytes = 16): string {
	const cryptoObj = globalThis.crypto;
	if (!cryptoObj?.getRandomValues) {
		throw new RiraLicenseError('WebCrypto getRandomValues is unavailable in this runtime');
	}
	const buf = new Uint8Array(numBytes);
	cryptoObj.getRandomValues(buf);
	let hex = '';
	for (let i = 0; i < buf.length; i++) {
		hex += buf[i]!.toString(16).padStart(2, '0');
	}
	return hex;
}

/**
 * Verifies an outbound RiraLicense webhook signature (`X-Rira-Signature` header).
 * Format: `sha256=<hex(HMAC-SHA256(secret, timestamp + "." + rawBody))>`.
 */
export async function verifyWebhookSignature(
	secret: string,
	timestamp: string,
	rawBody: string | Uint8Array,
	signatureHeader: string
): Promise<boolean> {
	if (!secret || !timestamp || !signatureHeader) {
		return false;
	}
	const subtle = getSubtleCrypto();
	const enc = new TextEncoder();
	const bodyBytes = typeof rawBody === 'string' ? enc.encode(rawBody) : rawBody;
	const prefixBytes = enc.encode(`${timestamp}.`);
	const message = new Uint8Array(prefixBytes.length + bodyBytes.length);
	message.set(prefixBytes, 0);
	message.set(bodyBytes, prefixBytes.length);

	const hmacKey = await subtle.importKey(
		'raw',
		toArrayBuffer(enc.encode(secret)),
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);
	const sigBuffer = await subtle.sign('HMAC', hmacKey, toArrayBuffer(message));
	const sigBytes = new Uint8Array(sigBuffer);
	let hex = '';
	for (let i = 0; i < sigBytes.length; i++) {
		hex += sigBytes[i]!.toString(16).padStart(2, '0');
	}
	const expected = `sha256=${hex}`;
	return timingSafeEqualStrings(expected, signatureHeader.trim().toLowerCase());
}

function timingSafeEqualStrings(a: string, b: string): boolean {
	if (a.length !== b.length) {
		return false;
	}
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	}
	return diff === 0;
}
