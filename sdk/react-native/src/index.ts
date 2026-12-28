// SPDX-License-Identifier: MIT
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { base64nopad, hex, utf8 } from '@scure/base';
import { RiraLicense as BaseClient } from '../../js/src/client.js';
import {
	ED25519_SPKI_PREFIX,
	verifyEncodedToken,
	type VerifiedSignedToken
} from '../../js/src/tokens.js';
import { RiraLicenseError, type RiraLicenseOptions as BaseOptions } from '../../js/src/types.js';

ed25519.hashes.sha512 = sha512;

export * from '../../js/src/types.js';
export {
	OFFLINE_GRANT_PREFIX,
	VALIDATION_TOKEN_PREFIX,
	VALIDATION_TOKEN_PREFIX_V2
} from '../../js/src/tokens.js';

export interface RiraLicenseOptions extends Omit<BaseOptions, 'apiKey'> {
	/** Supply the native CSPRNG, e.g. Expo Crypto.getRandomValues, when the global is absent. */
	getRandomValues?: (bytes: Uint8Array) => Uint8Array;
}

function decode(encoded: string): Uint8Array {
	return base64nopad.decode(encoded.replace(/-/g, '+').replace(/_/g, '/').replace(/={1,2}$/, ''));
}

function rawPublicKey(key: string): Uint8Array {
	const body = key.replace(/^-----BEGIN PUBLIC KEY-----([\s\S]+)-----END PUBLIC KEY-----$/, '$1');
	let bytes: Uint8Array;
	try {
		bytes = decode(body.replace(/\s/g, ''));
	} catch {
		throw new RiraLicenseError('Invalid base64 encoding in Ed25519 public key');
	}
	if (bytes.length === 32) return bytes;
	if (bytes.length === 44 && ED25519_SPKI_PREFIX.every((byte, i) => bytes[i] === byte)) {
		return bytes.subarray(ED25519_SPKI_PREFIX.length);
	}
	throw new RiraLicenseError('Invalid Ed25519 public key');
}

export class RiraLicense extends BaseClient {
	private readonly random?: RiraLicenseOptions['getRandomValues'];
	private readonly key?: Uint8Array;

	constructor(options: RiraLicenseOptions = {}) {
		super({ ...options, strictV2: options.strictV2 ?? true, apiKey: undefined });
		this.random = options.getRandomValues;
		if (this.publicKeyRaw) this.key = rawPublicKey(this.publicKeyRaw);
	}

	protected override generateNonce(): string {
		const bytes = new Uint8Array(16);
		if (this.random) {
			const random = this.random(bytes);
			if (random?.length !== bytes.length) {
				throw new RiraLicenseError('getRandomValues must return 16 random bytes');
			}
			return hex.encode(random);
		}
		if (!globalThis.crypto?.getRandomValues) {
			throw new RiraLicenseError('Provide a secure getRandomValues implementation to verify online licenses');
		}
		return hex.encode(globalThis.crypto.getRandomValues(bytes));
	}

	protected override async verifyToken<T>(prefixes: string[], token: string): Promise<VerifiedSignedToken<T>> {
		const key = this.key;
		if (!key) throw new RiraLicenseError('publicKey is required for cryptographic verification');
		return verifyEncodedToken<T>(prefixes, token, decode, utf8.encode, (signature, payload) =>
			ed25519.verify(signature, payload, key, { zip215: false })
		);
	}
}
