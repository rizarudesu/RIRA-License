// SPDX-License-Identifier: MIT
//
// RiraLicense — Official Go SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

package riralicense

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrMissingPublicKey        = errors.New("ed25519 public key is required")
	ErrInvalidPublicKey        = errors.New("invalid ed25519 public key")
	ErrInvalidTokenFormat      = errors.New("invalid signed token format")
	ErrInvalidTokenSignature   = errors.New("invalid ed25519 signature")
	ErrOfflineLicenseNotActive = errors.New("offline license status is not active")
	ErrOfflineLicenseExpired   = errors.New("offline license grant has expired")
	ErrOfflineLicenseMismatch  = errors.New("offline license constraint mismatch")
	ErrValidationTokenMismatch = errors.New("signed validation token claim mismatch")
	ErrValidationTokenExpired  = errors.New("signed validation token has expired")
	ErrOfflineClockRollback    = errors.New("offline clock check failed")
)

const defaultClockSkew = 30 * time.Second

// ParsePublicKey parses an Ed25519 public key encoded as PKIX PEM (`-----BEGIN PUBLIC KEY-----`),
// base64 PKIX SPKI DER, or raw 32-byte base64/base64url.
func ParsePublicKey(raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrMissingPublicKey
	}

	if strings.Contains(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, ErrInvalidPublicKey
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return nil, ErrInvalidPublicKey
		}
		return pub, nil
	}

	decoded, err := decodeFlexibleBase64(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	if len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	parsed, err := x509.ParsePKIXPublicKey(decoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	return pub, nil
}

// VerifyOfflineGrant verifies an Ed25519 `.lic` JSON bundle or raw `rira_lic_v1.<payload>.<sig>` token
// against publicKey and enforces status, expiration, and optional workspace/key/product/device bindings.
func VerifyOfflineGrant(
	publicKey ed25519.PublicKey,
	tokenOrBundle string,
	opts VerifyOfflineOptions,
) (*OfflineGrantPayload, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrMissingPublicKey
	}
	token, err := extractOfflineToken(tokenOrBundle)
	if err != nil {
		return nil, err
	}

	var payload OfflineGrantPayload
	if _, err := verifyEd25519Token(publicKey, []string{OfflineGrantTokenPrefix}, token, &payload); err != nil {
		return nil, err
	}

	if payload.Status != LicenseStatusActive && payload.Status != LicenseStatusTrial {
		return nil, fmt.Errorf("%w: %s", ErrOfflineLicenseNotActive, payload.Status)
	}

	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	if opts.CheckClock != nil {
		if err := opts.CheckClock(now); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrOfflineClockRollback, err)
		}
	}
	if payload.ExpiresAt != nil && !now.Before(payload.ExpiresAt.UTC()) {
		return nil, ErrOfflineLicenseExpired
	}

	if expectedWS := strings.TrimSpace(opts.WorkspaceID); expectedWS != "" {
		if payload.WorkspaceID != expectedWS {
			return nil, fmt.Errorf("%w: workspaceId", ErrOfflineLicenseMismatch)
		}
	}

	if expectedKey := strings.ToUpper(strings.TrimSpace(opts.LicenseKey)); expectedKey != "" {
		if strings.ToUpper(strings.TrimSpace(payload.LicenseKey)) != expectedKey {
			return nil, fmt.Errorf("%w: licenseKey", ErrOfflineLicenseMismatch)
		}
	}

	if expectedProd := strings.TrimSpace(opts.ProductID); expectedProd != "" {
		if payload.ProductID != expectedProd && payload.ProductSlug != expectedProd {
			return nil, fmt.Errorf("%w: productId", ErrOfflineLicenseMismatch)
		}
	}

	if expectedFp := strings.TrimSpace(opts.DeviceFingerprint); expectedFp != "" {
		if payload.DeviceFingerprint == "" {
			if !opts.AllowUnboundDevice {
				return nil, fmt.Errorf("%w: missing deviceFingerprint binding", ErrOfflineLicenseMismatch)
			}
		} else if payload.DeviceFingerprint != expectedFp {
			return nil, fmt.Errorf("%w: deviceFingerprint", ErrOfflineLicenseMismatch)
		}
	} else if payload.DeviceFingerprint != "" {
		return nil, fmt.Errorf("%w: deviceFingerprint", ErrOfflineLicenseMismatch)
	}

	return &payload, nil
}

// VerifyValidationToken verifies a signed `/api/v1/validate` token (`rira_val_v2` or `rira_val_v1`).
func VerifyValidationToken(publicKey ed25519.PublicKey, token string) (*SignedValidationPayload, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrMissingPublicKey
	}
	var payload SignedValidationPayload
	if _, err := verifyEd25519Token(publicKey, []string{ValidationTokenPrefixV2, ValidationTokenPrefix}, token, &payload); err != nil {
		return nil, err
	}
	return &payload, nil
}

// VerifyWebhookSignature validates an outbound RiraLicense webhook `X-Rira-Signature` header
// (`sha256=<hex(HMAC-SHA256(secret, timestamp + "." + body))>`).
func VerifyWebhookSignature(secret, timestamp string, body []byte, signatureHeader string) bool {
	if secret == "" || timestamp == "" || signatureHeader == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(signatureHeader))))
}

func verifyEd25519Token(pub ed25519.PublicKey, allowedPrefixes []string, token string, dst any) (string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return "", ErrInvalidTokenFormat
	}
	prefixOK := false
	for _, p := range allowedPrefixes {
		if parts[0] == p {
			prefixOK = true
			break
		}
	}
	if !prefixOK {
		return "", ErrInvalidTokenFormat
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ErrInvalidTokenFormat
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return "", ErrInvalidTokenSignature
	}
	if !ed25519.Verify(pub, payloadBytes, sigBytes) {
		return "", ErrInvalidTokenSignature
	}
	if err := json.Unmarshal(payloadBytes, dst); err != nil {
		return "", ErrInvalidTokenFormat
	}
	return parts[0], nil
}

func extractOfflineToken(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") {
		var bundle OfflineGrantBundle
		if err := json.Unmarshal([]byte(trimmed), &bundle); err != nil || strings.TrimSpace(bundle.Token) == "" {
			return "", ErrInvalidTokenFormat
		}
		return strings.TrimSpace(bundle.Token), nil
	}
	return trimmed, nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	cleaned := strings.NewReplacer("-", "+", "_", "/", "\n", "", "\r", "", " ", "").Replace(strings.TrimSpace(s))
	if rem := len(cleaned) % 4; rem != 0 {
		cleaned += strings.Repeat("=", 4-rem)
	}
	return base64.StdEncoding.DecodeString(cleaned)
}
