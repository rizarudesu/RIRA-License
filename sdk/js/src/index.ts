// SPDX-License-Identifier: MIT
//
// RiraLicense — Official JS/TS SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

export { RiraLicense } from './client.js';
export {
	OFFLINE_GRANT_PREFIX,
	VALIDATION_TOKEN_PREFIX,
	VALIDATION_TOKEN_PREFIX_V2,
	importEd25519PublicKey,
	verifySignedToken,
	verifySignedTokenWithPrefix,
	verifyWebhookSignature,
	type VerifiedSignedToken
} from './crypto.js';
export {
	RiraLicenseError,
	type ActivateOptions,
	type ActivateResult,
	type DeactivateOptions,
	type DeactivateResult,
	type DeviceActivationSummary,
	type LicenseStatus,
	type LicenseType,
	type OfflineGrantBundle,
	type OfflineGrantPayload,
	type PublicActivationSummary,
	type PublicKeyInfo,
	type PublicLicenseSummary,
	type RiraLicenseOptions,
	type SignedValidationPayload,
	type ValidateOptions,
	type ValidateResult,
	type VerifyOfflineOptions
} from './types.js';
