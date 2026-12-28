// SPDX-License-Identifier: MIT
//
// RiraLicense — Official Go SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

package riralicense

import (
	"fmt"
	"time"
)

type LicenseType string

const (
	LicenseTypePerpetual    LicenseType = "PERPETUAL"
	LicenseTypeSubscription LicenseType = "SUBSCRIPTION"
	LicenseTypeTrial        LicenseType = "TRIAL"
)

type LicenseStatus string

const (
	LicenseStatusActive    LicenseStatus = "ACTIVE"
	LicenseStatusTrial     LicenseStatus = "TRIAL"
	LicenseStatusSuspended LicenseStatus = "SUSPENDED"
	LicenseStatusRevoked   LicenseStatus = "REVOKED"
	LicenseStatusExpired   LicenseStatus = "EXPIRED"
)

const (
	OfflineGrantTokenPrefix = "rira_lic_v1"
	ValidationTokenPrefix   = "rira_val_v1"
	ValidationTokenPrefixV2 = "rira_val_v2"
)

// ValidateRequest carries inputs for POST /api/v1/validate.
type ValidateRequest struct {
	ProductID         string `json:"productId,omitempty"`
	LicenseKey        string `json:"licenseKey"`
	DeviceFingerprint string `json:"deviceFingerprint,omitempty"`
	DeviceName        string `json:"deviceName,omitempty"`
	AutoActivate      *bool  `json:"autoActivate,omitempty"`
	// RequireActivationProof requires an explicit token and a signed v2 proof without auto-activation.
	RequireActivationProof bool   `json:"requireActivationProof,omitempty"`
	Nonce                  string `json:"nonce,omitempty"`
	ActivationToken        string `json:"activationToken,omitempty"`
	// SkipSignatureCheck bypasses automatic Ed25519 token verification when true.
	SkipSignatureCheck bool `json:"-"`
}

// DeviceActivationSummary summarizes device binding state in a validation response.
type DeviceActivationSummary struct {
	Bound           bool  `json:"bound"`
	ProofVerified   bool  `json:"proofVerified,omitempty"`
	ActivationsUsed int32 `json:"activationsUsed"`
	ActivationsMax  int32 `json:"activationsMax"`
}

// ValidateResult represents the response from POST /api/v1/validate.
type ValidateResult struct {
	Valid            bool                    `json:"valid"`
	Status           LicenseStatus           `json:"status,omitempty"`
	LicenseType      LicenseType             `json:"licenseType,omitempty"`
	WorkspaceID      string                  `json:"workspaceId,omitempty"`
	ProductID        string                  `json:"productId,omitempty"`
	ProductSlug      string                  `json:"productSlug,omitempty"`
	DeviceActivation DeviceActivationSummary `json:"deviceActivation"`
	Entitlements     []string                `json:"entitlements"`
	ExpiresAt        *time.Time              `json:"expiresAt"`
	Reason           string                  `json:"reason,omitempty"`
	Algorithm        string                  `json:"algorithm,omitempty"`
	KeyID            string                  `json:"keyId,omitempty"`
	Nonce            string                  `json:"nonce,omitempty"`
	IssuedAt         string                  `json:"issuedAt,omitempty"`
	TokenExpiresAt   string                  `json:"tokenExpiresAt,omitempty"`
	Signature        string                  `json:"signature,omitempty"`
	Token            string                  `json:"token,omitempty"`
	ActivationToken  string                  `json:"activationToken,omitempty"`
}

// ActivateRequest carries inputs for POST /api/v1/activate.
type ActivateRequest struct {
	ProductID         string `json:"productId,omitempty"`
	LicenseKey        string `json:"licenseKey"`
	DeviceFingerprint string `json:"deviceFingerprint"`
	DeviceName        string `json:"deviceName,omitempty"`
	ActivationToken   string `json:"activationToken,omitempty"`
}

// DeactivateRequest carries inputs for POST /api/v1/deactivate.
type DeactivateRequest struct {
	ProductID         string `json:"productId,omitempty"`
	LicenseKey        string `json:"licenseKey"`
	DeviceFingerprint string `json:"deviceFingerprint"`
	ActivationToken   string `json:"activationToken,omitempty"`
}

// PublicActivationSummary represents the sanitized activation returned by /api/v1/activate.
type PublicActivationSummary struct {
	ID                string    `json:"id"`
	LicenseID         string    `json:"licenseId"`
	DeviceFingerprint string    `json:"deviceFingerprint"`
	DeviceName        string    `json:"deviceName"`
	LastValidatedAt   time.Time `json:"lastValidatedAt"`
	CreatedAt         time.Time `json:"createdAt"`
}

// PublicLicenseSummary represents the sanitized license returned by /api/v1/activate and /deactivate.
type PublicLicenseSummary struct {
	ID              string        `json:"id"`
	ProductID       string        `json:"productId"`
	LicenseKey      string        `json:"licenseKey"`
	LicenseType     LicenseType   `json:"licenseType"`
	Status          LicenseStatus `json:"status"`
	ActivationsMax  int32         `json:"activationsMax"`
	ActivationsUsed int32         `json:"activationsUsed"`
	Entitlements    []string      `json:"entitlements"`
	ExpiresAt       *time.Time    `json:"expiresAt,omitempty"`
}

// ActivateResult represents the response from POST /api/v1/activate.
type ActivateResult struct {
	Activated       bool                    `json:"activated"`
	Activation      PublicActivationSummary `json:"activation"`
	License         PublicLicenseSummary    `json:"license"`
	ActivationToken string                  `json:"activationToken,omitempty"`
}

// DeactivateResult represents the response from POST /api/v1/deactivate.
type DeactivateResult struct {
	Deactivated bool                 `json:"deactivated"`
	License     PublicLicenseSummary `json:"license"`
}

// PublicKeyInfo represents the response from GET /api/v1/public-key.
type PublicKeyInfo struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"keyId"`
	WorkspaceID  string `json:"workspaceId,omitempty"`
	PublicKey    string `json:"publicKey"`
	PublicKeyPEM string `json:"publicKeyPem"`
}

// OfflineGrantPayload is the decoded payload inside an Ed25519 `.lic` offline license token.
type OfflineGrantPayload struct {
	Version           string         `json:"version"`
	GrantID           string         `json:"grantId"`
	KeyID             string         `json:"keyId"`
	WorkspaceID       string         `json:"workspaceId"`
	ProductID         string         `json:"productId"`
	ProductSlug       string         `json:"productSlug,omitempty"`
	ProductName       string         `json:"productName,omitempty"`
	LicenseID         string         `json:"licenseId"`
	LicenseKey        string         `json:"licenseKey"`
	LicenseType       LicenseType    `json:"licenseType"`
	Status            LicenseStatus  `json:"status"`
	DeviceFingerprint string         `json:"deviceFingerprint,omitempty"`
	ActivationsMax    int32          `json:"activationsMax"`
	Entitlements      []string       `json:"entitlements"`
	CustomerName      string         `json:"customerName,omitempty"`
	CustomerEmail     string         `json:"customerEmail,omitempty"`
	Metadata          map[string]any `json:"metadata,omitempty"`
	IssuedAt          time.Time      `json:"issuedAt"`
	ExpiresAt         *time.Time     `json:"expiresAt,omitempty"`
}

// OfflineGrantBundle mirrors the JSON structure inside downloaded `<key>.lic` files.
type OfflineGrantBundle struct {
	Algorithm    string              `json:"algorithm"`
	KeyID        string              `json:"keyId"`
	PublicKey    string              `json:"publicKey"`
	PublicKeyPEM string              `json:"publicKeyPem"`
	Token        string              `json:"token"`
	Signature    string              `json:"signature"`
	Payload      OfflineGrantPayload `json:"payload"`
}

// SignedValidationPayload is the decoded payload inside a `rira_val_v2` / `rira_val_v1` validation token.
type SignedValidationPayload struct {
	Version           string                  `json:"version,omitempty"`
	WorkspaceID       string                  `json:"workspaceId,omitempty"`
	ProductID         string                  `json:"productId,omitempty"`
	ProductSlug       string                  `json:"productSlug,omitempty"`
	LicenseKey        string                  `json:"licenseKey"`
	Valid             bool                    `json:"valid"`
	Status            LicenseStatus           `json:"status,omitempty"`
	LicenseType       LicenseType             `json:"licenseType,omitempty"`
	DeviceActivation  DeviceActivationSummary `json:"deviceActivation"`
	DeviceFingerprint string                  `json:"deviceFingerprint,omitempty"`
	Entitlements      []string                `json:"entitlements"`
	ExpiresAt         *time.Time              `json:"expiresAt"`
	Reason            string                  `json:"reason,omitempty"`
	Nonce             string                  `json:"nonce,omitempty"`
	IssuedAt          string                  `json:"issuedAt"`
	TokenExpiresAt    string                  `json:"tokenExpiresAt,omitempty"`
	KeyID             string                  `json:"keyId"`
}

// VerifyOfflineOptions customizes constraint checks when verifying an offline `.lic` grant.
type VerifyOfflineOptions struct {
	DeviceFingerprint  string
	AllowUnboundDevice bool
	LicenseKey         string
	ProductID          string
	WorkspaceID        string
	// Now overrides time.Now() when verifying expiration (useful in tests).
	Now func() time.Time
	// CheckClock optionally validates the reference timestamp against a local monotonic high-water mark.
	CheckClock func(time.Time) error
}

// APIError represents an HTTP error returned by the RiraLicense API.
type APIError struct {
	Status  int               `json:"-"`
	Code    string            `json:"code,omitempty"`
	Message string            `json:"error"`
	Fields  map[string]string `json:"fields,omitempty"`
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("riralicense api error (%d): %s", e.Status, e.Message)
	}
	return fmt.Sprintf("riralicense api error (%d)", e.Status)
}
