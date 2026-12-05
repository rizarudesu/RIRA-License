// SPDX-License-Identifier: MIT
//
// RiraLicense — Official JS/TS SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

export type LicenseType = 'PERPETUAL' | 'SUBSCRIPTION' | 'TRIAL';
export type LicenseStatus = 'ACTIVE' | 'TRIAL' | 'SUSPENDED' | 'REVOKED' | 'EXPIRED';

export interface RiraLicenseOptions {
	/** Base URL of the RiraLicense server, e.g. "http://localhost:8080" or "https://license.example.com". */
	baseUrl?: string;
	/** Default product ID (UUID) or slug scoped to all validation/activation calls when omitted per-call. */
	productId?: string;
	/** Expected workspace UUID pinned to signed validation/offline tokens and public key lookups. */
	workspaceId?: string;
	/** Optional workspace API key (`rira_sk_...`) if calling control-plane endpoints or custom deployments. */
	apiKey?: string;
	/** Ed25519 public key (PKIX PEM, base64 SPKI DER, or raw 32-byte base64) for offline/signed verification. */
	publicKey?: string;
	/** Automatically verify `rira_val_v2`/`rira_val_v1` signatures on `/api/v1/validate` when `publicKey` is configured. Defaults to true. */
	verifySignatures?: boolean;
	/** Reject legacy `rira_val_v1` tokens and require strict `rira_val_v2` validation tokens. */
	strictV2?: boolean;
	/** Maximum accepted validation token age in milliseconds when `tokenExpiresAt` is absent (defaults to 300000 ms / 5m). */
	validationMaxAgeMs?: number;
	/** Reference clock function for freshness and expiration checks (defaults to `() => new Date()`). */
	now?: () => Date;
	/** Request timeout in milliseconds. Defaults to 10000 ms. */
	timeoutMs?: number;
	/** Optional custom fetch implementation (useful in tests or specialized runtimes). */
	fetch?: typeof globalThis.fetch;
}

export interface ValidateOptions {
	licenseKey: string;
	productId?: string;
	deviceFingerprint?: string;
	deviceName?: string;
	autoActivate?: boolean;
	/** Explicit anti-replay nonce; auto-generated via CSPRNG when signature verification is active. */
	nonce?: string;
	/** Per-activation proof token (overrides internal cache when provided). */
	activationToken?: string;
	/** Override automatic Ed25519 signature verification for this call. */
	verifySignature?: boolean;
}

export interface DeviceActivationSummary {
	bound: boolean;
	activationsUsed: number;
	activationsMax: number;
}

export interface ValidateResult {
	valid: boolean;
	status?: LicenseStatus;
	licenseType?: LicenseType;
	workspaceId?: string;
	productId?: string;
	productSlug?: string;
	deviceActivation: DeviceActivationSummary;
	entitlements: string[];
	expiresAt: string | null;
	reason?: string;
	algorithm?: string;
	keyId?: string;
	nonce?: string;
	issuedAt?: string;
	tokenExpiresAt?: string;
	signature?: string;
	token?: string;
	activationToken?: string;
}

export interface ActivateOptions {
	licenseKey: string;
	deviceFingerprint: string;
	deviceName?: string;
	productId?: string;
	activationToken?: string;
}

export interface DeactivateOptions {
	licenseKey: string;
	deviceFingerprint: string;
	productId?: string;
	activationToken?: string;
}

export interface PublicActivationSummary {
	id: string;
	licenseId: string;
	deviceFingerprint: string;
	deviceName: string;
	lastValidatedAt: string;
	createdAt: string;
}

export interface PublicLicenseSummary {
	id: string;
	productId: string;
	licenseKey: string;
	licenseType: LicenseType;
	status: LicenseStatus;
	activationsMax: number;
	activationsUsed: number;
	entitlements: string[];
	expiresAt?: string | null;
}

export interface ActivateResult {
	activated: boolean;
	activation: PublicActivationSummary;
	license: PublicLicenseSummary;
	activationToken?: string;
}

export interface DeactivateResult {
	deactivated: boolean;
	license: PublicLicenseSummary;
}

export interface PublicKeyInfo {
	algorithm: string;
	keyId: string;
	workspaceId?: string;
	publicKey: string;
	publicKeyPem: string;
}

export interface OfflineGrantPayload {
	version: string;
	grantId: string;
	keyId: string;
	workspaceId: string;
	productId: string;
	productSlug?: string;
	productName?: string;
	licenseId: string;
	licenseKey: string;
	licenseType: LicenseType;
	status: LicenseStatus;
	deviceFingerprint?: string;
	activationsMax: number;
	entitlements: string[];
	customerName?: string;
	customerEmail?: string;
	metadata?: Record<string, unknown>;
	issuedAt: string;
	expiresAt?: string | null;
}

export interface OfflineGrantBundle {
	algorithm: string;
	keyId: string;
	publicKey: string;
	publicKeyPem: string;
	token: string;
	signature: string;
	payload: OfflineGrantPayload;
}

export interface SignedValidationPayload {
	version?: string;
	workspaceId?: string;
	productId?: string;
	productSlug?: string;
	licenseKey: string;
	valid: boolean;
	status?: LicenseStatus;
	licenseType?: LicenseType;
	deviceActivation: DeviceActivationSummary;
	deviceFingerprint?: string;
	entitlements: string[];
	expiresAt: string | null;
	reason?: string;
	nonce?: string;
	issuedAt: string;
	tokenExpiresAt?: string;
	keyId: string;
}

export interface VerifyOfflineOptions {
	/** Require the grant to match this device fingerprint. Unbound grants (no fingerprint) are rejected unless `allowUnboundDevice` is true. */
	deviceFingerprint?: string;
	/** Allow verifying an offline `.lic` grant that has no `deviceFingerprint` binding even when `deviceFingerprint` is supplied. */
	allowUnboundDevice?: boolean;
	/** Require the grant to belong to this license key (case-insensitive). */
	licenseKey?: string;
	/** Require the grant to belong to this product UUID or slug. */
	productId?: string;
	/** Require the grant to belong to this workspace UUID. */
	workspaceId?: string;
	/** Reference clock timestamp used when verifying expiration. Defaults to `now()` or `new Date()`. */
	now?: Date;
	/** Optional monotonic clock / rollback verification hook invoked with the current reference Date. */
	checkClock?: (now: Date) => void | Promise<void>;
}

export class RiraLicenseError extends Error {
	readonly status: number;
	readonly code?: string;
	readonly fields?: Record<string, string>;

	constructor(message: string, status = 0, code?: string, fields?: Record<string, string>) {
		super(message);
		this.name = 'RiraLicenseError';
		this.status = status;
		this.code = code;
		this.fields = fields;
	}
}
