// SPDX-License-Identifier: MIT
//
// RiraLicense — Official JS/TS SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

import {
	OFFLINE_GRANT_PREFIX,
	VALIDATION_TOKEN_PREFIX,
	VALIDATION_TOKEN_PREFIX_V2,
	type VerifiedSignedToken
} from './tokens.js';
import { generateRandomNonceHex, importEd25519PublicKey, verifySignedTokenWithPrefix } from './crypto.js';
import {
	type ActivateOptions,
	type ActivateResult,
	type DeactivateOptions,
	type DeactivateResult,
	type OfflineGrantBundle,
	type OfflineGrantPayload,
	type PublicKeyInfo,
	RiraLicenseError,
	type RiraLicenseOptions,
	type SignedValidationPayload,
	type ValidateOptions,
	type ValidateResult,
	type VerifyOfflineOptions
} from './types.js';

const DEFAULT_VALIDATION_MAX_AGE_MS = 5 * 60 * 1000;
const DEFAULT_CLOCK_SKEW_MS = 30 * 1000;

export class RiraLicense {
	private readonly baseUrl: string;
	private readonly productId?: string;
	private readonly workspaceId?: string;
	private readonly apiKey?: string;
	protected readonly publicKeyRaw?: string;
	private readonly verifySignaturesByDefault: boolean;
	private readonly strictV2: boolean;
	private readonly validationMaxAgeMs: number;
	private readonly nowFn: () => Date;
	private readonly timeoutMs: number;
	private readonly fetchFn: typeof globalThis.fetch;
	private cachedCryptoKey?: Promise<CryptoKey>;
	private readonly activationTokens = new Map<string, string>();

	constructor(options: RiraLicenseOptions = {}) {
		this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
		this.productId = options.productId?.trim() || undefined;
		this.workspaceId = options.workspaceId?.trim() || undefined;
		this.apiKey = options.apiKey?.trim() || undefined;
		this.publicKeyRaw = options.publicKey?.trim() || undefined;
		this.verifySignaturesByDefault = options.verifySignatures ?? true;
		this.strictV2 = options.strictV2 ?? false;
		this.validationMaxAgeMs =
			options.validationMaxAgeMs !== undefined && options.validationMaxAgeMs > 0
				? options.validationMaxAgeMs
				: DEFAULT_VALIDATION_MAX_AGE_MS;
		this.nowFn = options.now ?? (() => new Date());
		this.timeoutMs = options.timeoutMs ?? 10_000;
		this.fetchFn = options.fetch ?? globalThis.fetch;
	}

	/** Fetches the server's Ed25519 public key bundle via `GET /api/v1/public-key`, scoped by workspaceId or productId. */
	async getPublicKey(options: { productId?: string; workspaceId?: string } = {}): Promise<PublicKeyInfo> {
		const wsId = options.workspaceId?.trim() || this.workspaceId;
		const prodId = options.productId?.trim() || this.productId;
		const qs = wsId
			? `workspaceId=${encodeURIComponent(wsId)}`
			: prodId ? `productId=${encodeURIComponent(prodId)}` : '';
		const path = qs ? `/api/v1/public-key?${qs}` : '/api/v1/public-key';
		return this.request<PublicKeyInfo>('GET', path);
	}

	/**
	 * Validates a license key online via `POST /api/v1/validate`.
	 * When `publicKey` is configured and signature verification is enabled, verifies the Ed25519 token
	 * (`rira_val_v2` / `rira_val_v1`), anti-replay nonce, product/workspace/device claims, freshness TTL,
	 * and reconstructs the returned `ValidateResult` exclusively from verified signed claims.
	 */
	async validate(options: ValidateOptions): Promise<ValidateResult> {
		const licenseKey = options.licenseKey.trim().toUpperCase();
		const deviceFingerprint = options.deviceFingerprint?.trim() || undefined;
		const productId = options.productId?.trim() || this.productId;
		if (!productId) {
			throw new RiraLicenseError('productId is required for validation');
		}

		const shouldVerify =
			options.verifySignature ?? Boolean(this.publicKeyRaw && this.verifySignaturesByDefault);
		if (shouldVerify && !this.publicKeyRaw) {
			throw new RiraLicenseError('publicKey is required for cryptographic verification');
		}
		let nonce = options.nonce?.trim() || undefined;
		if (shouldVerify && !nonce) {
			nonce = this.generateNonce();
		}

		let activationToken = options.activationToken?.trim() || undefined;
		if (!activationToken && deviceFingerprint) {
			activationToken = this.activationTokens.get(this.binding(productId, licenseKey, deviceFingerprint));
		}

		const res = await this.request<ValidateResult>('POST', '/api/v1/validate', {
			productId,
			licenseKey,
			deviceFingerprint,
			deviceName: options.deviceName?.trim() || undefined,
			autoActivate: options.autoActivate,
			nonce,
			activationToken
		});

		if (shouldVerify) {
			if (!res.token) {
				throw new RiraLicenseError('Validation response did not include a signed token');
			}
			const verified = await this.verifyValidationClaims(res.token, productId, nonce);
			if (verified.licenseKey.trim().toUpperCase() !== licenseKey) {
				throw new RiraLicenseError('Signed validation token licenseKey mismatch');
			}
			if (deviceFingerprint && (verified.deviceFingerprint?.trim() ?? '') !== deviceFingerprint) {
				throw new RiraLicenseError('Signed validation token deviceFingerprint mismatch');
			}
			if (res.valid !== verified.valid) {
				throw new RiraLicenseError('Signed validation token valid mismatch');
			}

			// Reconstruct security-critical fields exclusively from cryptographically verified claims.
			res.valid = verified.valid;
			res.status = verified.status;
			res.licenseType = verified.licenseType;
			res.workspaceId = verified.workspaceId;
			res.productId = verified.productId;
			res.productSlug = verified.productSlug;
			res.deviceActivation = verified.deviceActivation;
			res.entitlements = Array.isArray(verified.entitlements) ? verified.entitlements : [];
			res.expiresAt = verified.expiresAt ?? null;
			res.reason = verified.reason;
			res.keyId = verified.keyId;
			res.nonce = verified.nonce;
			res.issuedAt = verified.issuedAt;
			res.tokenExpiresAt = verified.tokenExpiresAt;
		}

		if (res.valid && res.activationToken && deviceFingerprint) {
			this.activationTokens.set(this.binding(productId, licenseKey, deviceFingerprint), res.activationToken);
		}

		return res;
	}

	/** Binds a device fingerprint to a license via `POST /api/v1/activate`. */
	async activate(options: ActivateOptions): Promise<ActivateResult> {
		const productId = options.productId?.trim() || this.productId;
		if (!productId) {
			throw new RiraLicenseError('productId is required for activation');
		}
		const licenseKey = options.licenseKey.trim().toUpperCase();
		const deviceFingerprint = options.deviceFingerprint.trim();

		const res = await this.request<ActivateResult>('POST', '/api/v1/activate', {
			productId,
			licenseKey,
			deviceFingerprint,
			deviceName: options.deviceName?.trim() || undefined,
			activationToken: options.activationToken?.trim() ||
				this.activationTokens.get(this.binding(productId, licenseKey, deviceFingerprint))
		});
		if (res.activated && res.activationToken && deviceFingerprint) {
			this.activationTokens.set(this.binding(productId, licenseKey, deviceFingerprint), res.activationToken);
		}
		return res;
	}

	/** Unbinds a device fingerprint from a license via `POST /api/v1/deactivate`. */
	async deactivate(options: DeactivateOptions): Promise<DeactivateResult> {
		const productId = options.productId?.trim() || this.productId;
		if (!productId) {
			throw new RiraLicenseError('productId is required for deactivation');
		}
		const licenseKey = options.licenseKey.trim().toUpperCase();
		const deviceFingerprint = options.deviceFingerprint.trim();
		const activationToken =
			options.activationToken?.trim() ||
			this.activationTokens.get(this.binding(productId, licenseKey, deviceFingerprint));

		const res = await this.request<DeactivateResult>('POST', '/api/v1/deactivate', {
			productId,
			licenseKey,
			deviceFingerprint,
			activationToken
		});
		if (res.deactivated) this.activationTokens.delete(this.binding(productId, licenseKey, deviceFingerprint));
		return res;
	}

	/**
	 * Verifies an Ed25519 offline license grant (`.lic` JSON bundle string or raw `rira_lic_v1.<payload>.<sig>` token)
	 * against the configured `publicKey`, rejecting tampered, expired, non-active, unbound (by default), or mismatched grants.
	 */
	async verifyOfflineToken(
		tokenOrBundle: string | OfflineGrantBundle,
		options: VerifyOfflineOptions = {}
	): Promise<OfflineGrantPayload> {
		const rawToken = extractOfflineToken(tokenOrBundle);
		const { payload } = await this.verifyToken<OfflineGrantPayload>([OFFLINE_GRANT_PREFIX], rawToken);
		if (payload.version !== OFFLINE_GRANT_PREFIX) {
			throw new RiraLicenseError('Offline license grant version mismatch');
		}

		if (payload.status !== 'ACTIVE' && payload.status !== 'TRIAL') {
			throw new RiraLicenseError(`Offline license status is not active: ${payload.status}`);
		}

		const now = options.now ?? this.nowFn();
		if (options.checkClock) {
			await options.checkClock(now);
		}
		if (payload.expiresAt) {
			const expMs = Date.parse(payload.expiresAt);
			if (Number.isNaN(expMs) || expMs <= now.getTime()) {
				throw new RiraLicenseError('Offline license grant has expired');
			}
		}

		const expectedWorkspace = options.workspaceId?.trim() || this.workspaceId;
		if (expectedWorkspace && payload.workspaceId !== expectedWorkspace) {
			throw new RiraLicenseError('Offline license grant workspaceId mismatch');
		}

		if (options.licenseKey) {
			const expectedKey = options.licenseKey.trim().toUpperCase();
			if (payload.licenseKey.toUpperCase() !== expectedKey) {
				throw new RiraLicenseError('Offline license grant licenseKey mismatch');
			}
		}

		const expectedProduct = options.productId?.trim() || this.productId;
		if (expectedProduct && payload.productId !== expectedProduct && payload.productSlug !== expectedProduct) {
			throw new RiraLicenseError('Offline license grant product mismatch');
		}

		const expectedFp = options.deviceFingerprint?.trim();
		if (expectedFp) {
			if (!payload.deviceFingerprint) {
				if (!options.allowUnboundDevice) {
					throw new RiraLicenseError('Offline license grant missing deviceFingerprint binding');
				}
			} else if (payload.deviceFingerprint !== expectedFp) {
				throw new RiraLicenseError('Offline license grant deviceFingerprint mismatch');
			}
		} else if (payload.deviceFingerprint) {
			throw new RiraLicenseError('Offline license grant deviceFingerprint mismatch');
		}

		return payload;
	}

	/** Verifies an Ed25519 signed validation token (`rira_val_v2.<payload>.<sig>`, or `rira_val_v1` unless `strictV2` is enabled), including freshness checks. */
	async verifyValidationToken(token: string): Promise<SignedValidationPayload> {
		return this.verifyValidationClaims(token, this.productId);
	}

	private async verifyValidationClaims(
		token: string,
		productId?: string,
		nonce?: string
	): Promise<SignedValidationPayload> {
		const allowed = this.strictV2
			? [VALIDATION_TOKEN_PREFIX_V2]
			: [VALIDATION_TOKEN_PREFIX_V2, VALIDATION_TOKEN_PREFIX];
		const { prefix, payload } = await this.verifyToken<SignedValidationPayload>(allowed, token);
		const legacy = prefix === VALIDATION_TOKEN_PREFIX;
		if (
			(payload.version ?? VALIDATION_TOKEN_PREFIX) !== prefix ||
			typeof payload.valid !== 'boolean' ||
			!payload.licenseKey
		) {
			throw new RiraLicenseError('Signed validation token version or claims mismatch');
		}
		if (this.workspaceId && payload.workspaceId !== this.workspaceId) {
			throw new RiraLicenseError('Signed validation token workspaceId mismatch');
		}
		const allowMissingProduct = legacy || (!payload.valid && payload.reason === 'license_not_found');
		const unscoped = !payload.productId && !payload.productSlug;
		if (
			productId &&
			!(allowMissingProduct && unscoped) &&
			payload.productId !== productId &&
			payload.productSlug !== productId
		) {
			throw new RiraLicenseError('Signed validation token productId mismatch');
		}
		if (nonce && (!legacy || payload.nonce) && payload.nonce !== nonce) {
			throw new RiraLicenseError('Signed validation token nonce mismatch');
		}
		this.verifyValidationTokenFreshness(prefix, payload);
		return payload;
	}

	private verifyValidationTokenFreshness(prefix: string, verified: SignedValidationPayload): void {
		const nowMs = this.nowFn().getTime();
		const issuedMs = Date.parse(verified.issuedAt);
		if (Number.isNaN(issuedMs) || issuedMs > nowMs + DEFAULT_CLOCK_SKEW_MS) {
			throw new RiraLicenseError('Invalid signed validation token issuedAt');
		}
		if (!verified.tokenExpiresAt && prefix === VALIDATION_TOKEN_PREFIX_V2) {
			throw new RiraLicenseError('Signed v2 validation token is missing tokenExpiresAt');
		}
		const expMs = verified.tokenExpiresAt
			? Date.parse(verified.tokenExpiresAt)
			: issuedMs + this.validationMaxAgeMs;
		if (Number.isNaN(expMs)) {
			throw new RiraLicenseError('Invalid signed validation token tokenExpiresAt');
		}
		if (expMs < issuedMs || nowMs > expMs + DEFAULT_CLOCK_SKEW_MS) {
			throw new RiraLicenseError('Signed validation token has expired');
		}
	}

	private binding(productId: string, licenseKey: string, fingerprint: string): string {
		return JSON.stringify([productId, licenseKey, fingerprint]);
	}

	/** Checks whether an entitlement flag is included in a validation result, offline payload, or string list. */
	hasEntitlement(
		source: Pick<ValidateResult, 'entitlements'> | Pick<OfflineGrantPayload, 'entitlements'> | string[],
		entitlement: string
	): boolean {
		const list = Array.isArray(source) ? source : source.entitlements;
		return Array.isArray(list) && list.includes(entitlement);
	}

	protected generateNonce(): string {
		return generateRandomNonceHex(16);
	}

	protected async verifyToken<T>(prefixes: string[], token: string): Promise<VerifiedSignedToken<T>> {
		return verifySignedTokenWithPrefix<T>(await this.getVerificationKey(), prefixes, token);
	}

	private getVerificationKey(): Promise<CryptoKey> {
		if (!this.publicKeyRaw) {
			return Promise.reject(new RiraLicenseError('publicKey is required for cryptographic verification'));
		}
		if (!this.cachedCryptoKey) {
			this.cachedCryptoKey = importEd25519PublicKey(this.publicKeyRaw).catch((err) => {
				this.cachedCryptoKey = undefined;
				throw err;
			});
		}
		return this.cachedCryptoKey;
	}

	private async request<T>(method: string, path: string, body?: Record<string, unknown>): Promise<T> {
		if (!this.baseUrl) {
			throw new RiraLicenseError('baseUrl is required for online API requests');
		}
		if (!this.fetchFn) {
			throw new RiraLicenseError('fetch API is unavailable in this runtime');
		}

		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(), this.timeoutMs);

		try {
			const headers: Record<string, string> = {
				Accept: 'application/json'
			};
			if (this.apiKey) {
				headers.Authorization = `Bearer ${this.apiKey}`;
			}
			let serializedBody: string | undefined;
			if (body !== undefined) {
				headers['Content-Type'] = 'application/json';
				serializedBody = JSON.stringify(body);
			}

			const response = await this.fetchFn(`${this.baseUrl}${path}`, {
				method,
				headers,
				body: serializedBody,
				signal: controller.signal
			});

			const text = await response.text();
			let parsed: Record<string, unknown> = {};
			if (text) {
				try {
					parsed = JSON.parse(text) as Record<string, unknown>;
				} catch {
					if (!response.ok) {
						throw new RiraLicenseError(`HTTP ${response.status}`, response.status);
					}
					throw new RiraLicenseError('Invalid JSON response from server', response.status);
				}
			}

			if (!response.ok) {
				const message =
					typeof parsed.error === 'string' && parsed.error
						? parsed.error
						: `Request failed with HTTP ${response.status}`;
				const code = typeof parsed.code === 'string' ? parsed.code : undefined;
				const fields =
					typeof parsed.fields === 'object' && parsed.fields !== null
						? (parsed.fields as Record<string, string>)
						: undefined;
				throw new RiraLicenseError(message, response.status, code, fields);
			}

			return parsed as unknown as T;
		} catch (err) {
			if (err instanceof RiraLicenseError) {
				throw err;
			}
			if (err instanceof Error && err.name === 'AbortError') {
				throw new RiraLicenseError(`Request timed out after ${this.timeoutMs}ms`);
			}
			throw new RiraLicenseError(err instanceof Error ? err.message : 'Network request failed');
		} finally {
			clearTimeout(timer);
		}
	}
}

function extractOfflineToken(input: string | OfflineGrantBundle): string {
	if (typeof input !== 'string') {
		return input.token;
	}
	const trimmed = input.trim();
	if (trimmed.startsWith('{')) {
		try {
			const parsed = JSON.parse(trimmed) as Partial<OfflineGrantBundle>;
			if (typeof parsed.token === 'string' && parsed.token) {
				return parsed.token;
			}
		} catch {
			throw new RiraLicenseError('Invalid JSON offline .lic bundle');
		}
	}
	return trimmed;
}
