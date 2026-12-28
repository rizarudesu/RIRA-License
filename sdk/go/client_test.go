// SPDX-License-Identifier: MIT
//
// RiraLicense — Official Go SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

package riralicense

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testKeyPair(seedMaterial string) (ed25519.PrivateKey, ed25519.PublicKey, PublicKeyInfo) {
	h := sha256.New()
	h.Write([]byte("riralicense-ed25519-signing-key-v1:"))
	h.Write([]byte(seedMaterial))
	priv := ed25519.NewKeyFromSeed(h.Sum(nil))
	pub := priv.Public().(ed25519.PublicKey)
	pubHash := sha256.Sum256(pub)
	keyID := "ed25519:" + hex.EncodeToString(pubHash[:8])
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pemStr := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	return priv, pub, PublicKeyInfo{
		Algorithm:    "Ed25519",
		KeyID:        keyID,
		PublicKey:    base64.StdEncoding.EncodeToString(pub),
		PublicKeyPEM: pemStr,
	}
}

func signPayloadToken(priv ed25519.PrivateKey, prefix string, payload any) string {
	raw, _ := json.Marshal(payload)
	sig := ed25519.Sign(priv, raw)
	return prefix + "." + base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestParsePublicKeyFormats(t *testing.T) {
	_, pub, info := testKeyPair("sdk-go-key-formats")
	der, _ := x509.MarshalPKIXPublicKey(pub)
	spkiB64 := base64.StdEncoding.EncodeToString(der)

	for _, candidate := range []string{info.PublicKeyPEM, spkiB64, info.PublicKey} {
		parsed, err := ParsePublicKey(candidate)
		if err != nil {
			t.Fatalf("ParsePublicKey(%q) error = %v", candidate, err)
		}
		if !parsed.Equal(pub) {
			t.Fatalf("parsed public key mismatch")
		}
	}

	if _, err := ParsePublicKey(""); !errors.Is(err, ErrMissingPublicKey) {
		t.Fatalf("expected ErrMissingPublicKey, got %v", err)
	}
	if _, err := ParsePublicKey("not-a-valid-key"); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey, got %v", err)
	}
}

func TestClientOnlineFlowsAndSignedValidation(t *testing.T) {
	priv, _, pubInfo := testKeyPair("sdk-go-online-test")
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/public-key":
			_ = json.NewEncoder(w).Encode(pubInfo)
		case "/api/v1/activate":
			var body ActivateRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(ActivateResult{
				Activated: true,
				Activation: PublicActivationSummary{
					ID:                "act-1",
					LicenseID:         "lic-1",
					DeviceFingerprint: body.DeviceFingerprint,
					DeviceName:        body.DeviceName,
					LastValidatedAt:   now,
					CreatedAt:         now,
				},
				License: PublicLicenseSummary{
					ID:              "lic-1",
					ProductID:       "prod-1",
					LicenseKey:      body.LicenseKey,
					LicenseType:     LicenseTypePerpetual,
					Status:          LicenseStatusActive,
					ActivationsMax:  3,
					ActivationsUsed: 1,
					Entitlements:    []string{"pro_export"},
				},
				ActivationToken: "acttok_test_01",
			})
		case "/api/v1/validate":
			var body ValidateRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.LicenseKey == "RIRA-FAIL-0000-0000" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "license not found"})
				return
			}
			valPayload := SignedValidationPayload{
				Version:           ValidationTokenPrefixV2,
				WorkspaceID:       "ws-1",
				ProductID:         "prod-uuid-1",
				ProductSlug:       "prod_desktop_studio",
				LicenseKey:        body.LicenseKey,
				Valid:             true,
				Status:            LicenseStatusActive,
				LicenseType:       LicenseTypePerpetual,
				DeviceActivation:  DeviceActivationSummary{Bound: true, ActivationsUsed: 1, ActivationsMax: 3},
				DeviceFingerprint: body.DeviceFingerprint,
				Entitlements:      []string{"pro_export", "offline_mode"},
				Nonce:             body.Nonce,
				IssuedAt:          now.Format(time.RFC3339),
				TokenExpiresAt:    now.Add(5 * time.Minute).Format(time.RFC3339),
				KeyID:             pubInfo.KeyID,
			}
			tok := signPayloadToken(priv, ValidationTokenPrefixV2, valPayload)
			sigPart := strings.Split(tok, ".")[2]
			_ = json.NewEncoder(w).Encode(ValidateResult{
				Valid:            true,
				Status:           LicenseStatusActive,
				LicenseType:      LicenseTypePerpetual,
				WorkspaceID:      "ws-1",
				ProductID:        "prod-uuid-1",
				ProductSlug:      "prod_desktop_studio",
				DeviceActivation: valPayload.DeviceActivation,
				Entitlements:     valPayload.Entitlements,
				Algorithm:        "Ed25519",
				KeyID:            pubInfo.KeyID,
				Nonce:            body.Nonce,
				IssuedAt:         valPayload.IssuedAt,
				TokenExpiresAt:   valPayload.TokenExpiresAt,
				Signature:        sigPart,
				Token:            tok,
			})
		case "/api/v1/deactivate":
			var body DeactivateRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.ActivationToken != "acttok_test_01" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid activation token"})
				return
			}
			_ = json.NewEncoder(w).Encode(DeactivateResult{
				Deactivated: true,
				License: PublicLicenseSummary{
					ID:              "lic-1",
					LicenseKey:      "RIRA-TEST-1234-ABCD",
					Status:          LicenseStatusActive,
					ActivationsUsed: 0,
					ActivationsMax:  3,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := New(Config{
		BaseURL:     srv.URL,
		ProductID:   "prod_desktop_studio",
		WorkspaceID: "ws-1",
		PublicKey:   pubInfo.PublicKeyPEM,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx := context.Background()
	fetchedKey, err := client.GetPublicKey(ctx)
	if err != nil || fetchedKey.KeyID != pubInfo.KeyID {
		t.Fatalf("GetPublicKey() failed: err=%v res=%+v", err, fetchedKey)
	}

	actRes, err := client.Activate(ctx, ActivateRequest{
		LicenseKey:        "rira-test-1234-abcd",
		DeviceFingerprint: "fp-go-01",
		DeviceName:        "Workstation Go",
	})
	if err != nil || !actRes.Activated || actRes.License.LicenseKey != "RIRA-TEST-1234-ABCD" || actRes.ActivationToken != "acttok_test_01" {
		t.Fatalf("Activate() failed: err=%v res=%+v", err, actRes)
	}

	valRes, err := client.Validate(ctx, ValidateRequest{
		LicenseKey:        "rira-test-1234-abcd",
		DeviceFingerprint: "fp-go-01",
	})
	if err != nil || !valRes.Valid || !HasEntitlement(valRes.Entitlements, "pro_export") {
		t.Fatalf("Validate() failed: err=%v res=%+v", err, valRes)
	}

	// Deactivate automatically attaches cached activationToken from Activate().
	deactRes, err := client.Deactivate(ctx, DeactivateRequest{
		LicenseKey:        "RIRA-TEST-1234-ABCD",
		DeviceFingerprint: "fp-go-01",
	})
	if err != nil || !deactRes.Deactivated {
		t.Fatalf("Deactivate() failed: err=%v res=%+v", err, deactRes)
	}

	_, err = client.Validate(ctx, ValidateRequest{LicenseKey: "RIRA-FAIL-0000-0000"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Fatalf("expected *APIError 404, got %v", err)
	}
}

func TestClientAdversarialValidationBypassBlocked(t *testing.T) {
	priv, _, pubInfo := testKeyPair("sdk-go-adversarial")
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)

	var handlerMode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body ValidateRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")

		switch handlerMode {
		case "forged_outer_json_on_valid_false_token":
			// Server legitimately signed valid=false (e.g. license_revoked), MITM rewrote outer JSON to valid=true + enterprise!
			signed := SignedValidationPayload{
				Version:           ValidationTokenPrefixV2,
				WorkspaceID:       "ws-1",
				ProductID:         "prod-uuid-1",
				ProductSlug:       "prod_desktop_studio",
				LicenseKey:        body.LicenseKey,
				Valid:             false,
				Status:            LicenseStatusRevoked,
				DeviceFingerprint: body.DeviceFingerprint,
				Entitlements:      []string{},
				Reason:            "license_revoked",
				Nonce:             body.Nonce,
				IssuedAt:          now.Format(time.RFC3339),
				TokenExpiresAt:    now.Add(5 * time.Minute).Format(time.RFC3339),
				KeyID:             pubInfo.KeyID,
			}
			tok := signPayloadToken(priv, ValidationTokenPrefixV2, signed)
			_ = json.NewEncoder(w).Encode(ValidateResult{
				Valid:        true,
				Status:       LicenseStatusActive,
				Entitlements: []string{"enterprise"},
				Token:        tok,
			})
		case "forged_outer_entitlements":
			signed := SignedValidationPayload{
				Version:           ValidationTokenPrefixV2,
				WorkspaceID:       "ws-1",
				ProductID:         "prod-uuid-1",
				ProductSlug:       "prod_desktop_studio",
				LicenseKey:        body.LicenseKey,
				Valid:             true,
				Status:            LicenseStatusActive,
				DeviceActivation:  DeviceActivationSummary{Bound: true, ActivationsUsed: 1, ActivationsMax: 1},
				DeviceFingerprint: body.DeviceFingerprint,
				Entitlements:      []string{"basic"},
				Nonce:             body.Nonce,
				IssuedAt:          now.Format(time.RFC3339),
				TokenExpiresAt:    now.Add(5 * time.Minute).Format(time.RFC3339),
				KeyID:             pubInfo.KeyID,
			}
			tok := signPayloadToken(priv, ValidationTokenPrefixV2, signed)
			_ = json.NewEncoder(w).Encode(ValidateResult{
				Valid:        true,
				Status:       LicenseStatusActive,
				Entitlements: []string{"basic", "enterprise"}, // tampered outer JSON
				Token:        tok,
			})
		case "wrong_product":
			signed := SignedValidationPayload{
				Version:           ValidationTokenPrefixV2,
				WorkspaceID:       "ws-1",
				ProductID:         "other-prod-uuid",
				ProductSlug:       "other_cheap_app",
				LicenseKey:        body.LicenseKey,
				Valid:             true,
				Status:            LicenseStatusActive,
				DeviceFingerprint: body.DeviceFingerprint,
				Entitlements:      []string{"pro_export"},
				Nonce:             body.Nonce,
				IssuedAt:          now.Format(time.RFC3339),
				TokenExpiresAt:    now.Add(5 * time.Minute).Format(time.RFC3339),
				KeyID:             pubInfo.KeyID,
			}
			tok := signPayloadToken(priv, ValidationTokenPrefixV2, signed)
			_ = json.NewEncoder(w).Encode(ValidateResult{Valid: true, Token: tok})
		case "replayed_nonce_or_expired":
			signed := SignedValidationPayload{
				Version:           ValidationTokenPrefixV2,
				WorkspaceID:       "ws-1",
				ProductID:         "prod-uuid-1",
				ProductSlug:       "prod_desktop_studio",
				LicenseKey:        body.LicenseKey,
				Valid:             true,
				Status:            LicenseStatusActive,
				DeviceFingerprint: body.DeviceFingerprint,
				Entitlements:      []string{"pro_export"},
				Nonce:             "stale-nonce",
				IssuedAt:          now.Add(-15 * time.Minute).Format(time.RFC3339),
				TokenExpiresAt:    now.Add(-10 * time.Minute).Format(time.RFC3339),
				KeyID:             pubInfo.KeyID,
			}
			tok := signPayloadToken(priv, ValidationTokenPrefixV2, signed)
			_ = json.NewEncoder(w).Encode(ValidateResult{Valid: true, Token: tok})
		}
	}))
	defer srv.Close()

	client, err := New(Config{
		BaseURL:     srv.URL,
		ProductID:   "prod_desktop_studio",
		WorkspaceID: "ws-1",
		PublicKey:   pubInfo.PublicKeyPEM,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	ctx := context.Background()

	handlerMode = "forged_outer_json_on_valid_false_token"
	if _, err := client.Validate(ctx, ValidateRequest{LicenseKey: "RIRA-FAKE-1111-2222", DeviceFingerprint: "fp-1"}); !errors.Is(err, ErrValidationTokenMismatch) {
		t.Fatalf("expected ErrValidationTokenMismatch when outer valid=true contradicts signed valid=false, got %v", err)
	}

	handlerMode = "forged_outer_entitlements"
	res, err := client.Validate(ctx, ValidateRequest{LicenseKey: "RIRA-TEST-1111-2222", DeviceFingerprint: "fp-1"})
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if HasEntitlement(res.Entitlements, "enterprise") || !HasEntitlement(res.Entitlements, "basic") {
		t.Fatalf("expected SDK to overwrite tampered outer entitlements with signed claims, got %+v", res.Entitlements)
	}

	handlerMode = "wrong_product"
	if _, err := client.Validate(ctx, ValidateRequest{LicenseKey: "RIRA-TEST-1111-2222", DeviceFingerprint: "fp-1"}); !errors.Is(err, ErrValidationTokenMismatch) {
		t.Fatalf("expected ErrValidationTokenMismatch for wrong product token, got %v", err)
	}

	handlerMode = "replayed_nonce_or_expired"
	if _, err := client.Validate(ctx, ValidateRequest{LicenseKey: "RIRA-TEST-1111-2222", DeviceFingerprint: "fp-1"}); !errors.Is(err, ErrValidationTokenMismatch) {
		t.Fatalf("expected ErrValidationTokenMismatch for mismatched nonce, got %v", err)
	}
}

func TestOfflineGrantAndWebhookVerification(t *testing.T) {
	priv, _, pubInfo := testKeyPair("sdk-go-offline-test")
	client, err := New(Config{
		ProductID:   "studio_pro",
		WorkspaceID: "ws-1",
		PublicKey:   pubInfo.PublicKey,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	exp := now.Add(7 * 24 * time.Hour)
	payload := OfflineGrantPayload{
		Version:           OfflineGrantTokenPrefix,
		GrantID:           "grant-1",
		KeyID:             pubInfo.KeyID,
		WorkspaceID:       "ws-1",
		ProductID:         "prod-uuid-1",
		ProductSlug:       "studio_pro",
		LicenseID:         "lic-uuid-1",
		LicenseKey:        "RIRA-OFFL-1111-2222",
		LicenseType:       LicenseTypeSubscription,
		Status:            LicenseStatusActive,
		DeviceFingerprint: "fp-airgap-99",
		ActivationsMax:    2,
		Entitlements:      []string{"offline_mode", "cluster"},
		IssuedAt:          now,
		ExpiresAt:         &exp,
	}
	token := signPayloadToken(priv, OfflineGrantTokenPrefix, payload)
	bundleJSON, _ := json.Marshal(OfflineGrantBundle{
		Algorithm:    "Ed25519",
		KeyID:        pubInfo.KeyID,
		PublicKey:    pubInfo.PublicKey,
		PublicKeyPEM: pubInfo.PublicKeyPEM,
		Token:        token,
		Signature:    strings.Split(token, ".")[2],
		Payload:      payload,
	})

	clockNow := func() time.Time { return now }
	verified, err := client.VerifyOfflineToken(string(bundleJSON), VerifyOfflineOptions{
		DeviceFingerprint: "fp-airgap-99",
		LicenseKey:        "rira-offl-1111-2222",
		Now:               clockNow,
	})
	if err != nil || verified.LicenseKey != "RIRA-OFFL-1111-2222" || !HasEntitlement(verified.Entitlements, "cluster") {
		t.Fatalf("VerifyOfflineToken() failed: err=%v res=%+v", err, verified)
	}

	// Wrong device fingerprint -> mismatch error
	if _, err := client.VerifyOfflineToken(token, VerifyOfflineOptions{
		DeviceFingerprint: "fp-wrong",
		Now:               clockNow,
	}); !errors.Is(err, ErrOfflineLicenseMismatch) {
		t.Fatalf("expected ErrOfflineLicenseMismatch, got %v", err)
	}

	// Unbound offline grant must be rejected when DeviceFingerprint is required unless AllowUnboundDevice=true.
	unboundPayload := payload
	unboundPayload.DeviceFingerprint = ""
	unboundToken := signPayloadToken(priv, OfflineGrantTokenPrefix, unboundPayload)
	if _, err := client.VerifyOfflineToken(unboundToken, VerifyOfflineOptions{
		DeviceFingerprint: "fp-airgap-99",
		Now:               clockNow,
	}); !errors.Is(err, ErrOfflineLicenseMismatch) {
		t.Fatalf("expected ErrOfflineLicenseMismatch for unbound grant when DeviceFingerprint requested, got %v", err)
	}
	if _, err := client.VerifyOfflineToken(unboundToken, VerifyOfflineOptions{
		DeviceFingerprint:  "fp-airgap-99",
		AllowUnboundDevice: true,
		Now:                clockNow,
	}); err != nil {
		t.Fatalf("expected unbound grant to succeed with AllowUnboundDevice=true, got %v", err)
	}

	// Expired clock -> expired error
	if _, err := client.VerifyOfflineToken(token, VerifyOfflineOptions{
		DeviceFingerprint: "fp-airgap-99",
		Now:               func() time.Time { return exp.Add(time.Minute) },
	}); !errors.Is(err, ErrOfflineLicenseExpired) {
		t.Fatalf("expected ErrOfflineLicenseExpired, got %v", err)
	}

	// Tampered signature -> signature error
	if _, err := client.VerifyOfflineToken(token+"x", VerifyOfflineOptions{
		DeviceFingerprint: "fp-airgap-99",
		Now:               clockNow,
	}); !errors.Is(err, ErrInvalidTokenSignature) {
		t.Fatalf("expected ErrInvalidTokenSignature, got %v", err)
	}

	// Webhook HMAC-SHA256 verification
	const secret = "whsec_go_sdk_test"
	const ts = "1790000000"
	body := []byte(`{"event":"license.issued","data":{"licenseKey":"RIRA-1111-2222-3333"}}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	sigHeader := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	if !VerifyWebhookSignature(secret, ts, body, sigHeader) {
		t.Fatal("expected VerifyWebhookSignature to return true")
	}
	if VerifyWebhookSignature(secret, ts, body, sigHeader[:len(sigHeader)-2]+"00") {
		t.Fatal("expected VerifyWebhookSignature to reject tampered signature")
	}
}

func TestValidateNotFoundAndStrictVerifyValidationToken(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			LicenseKey string `json:"licenseKey"`
			Nonce      string `json:"nonce"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		payload := SignedValidationPayload{
			Version:        ValidationTokenPrefixV2,
			LicenseKey:     body.LicenseKey,
			Valid:          false,
			Reason:         "license_not_found",
			Entitlements:   []string{},
			Nonce:          body.Nonce,
			IssuedAt:       now.Format(time.RFC3339),
			TokenExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339),
			KeyID:          "ed25519:test",
		}
		tok := signPayloadToken(priv, ValidationTokenPrefixV2, payload)
		_ = json.NewEncoder(w).Encode(ValidateResult{
			Valid:        false,
			Reason:       "license_not_found",
			Entitlements: []string{},
			Nonce:        body.Nonce,
			Token:        tok,
		})
	}))
	defer ts.Close()

	client, err := New(Config{
		BaseURL:   ts.URL,
		ProductID: "desktop_studio",
		PublicKey: pubPEM,
		StrictV2:  true,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Signed rira_val_v2 license_not_found with empty productId/productSlug returns valid=false cleanly.
	res, err := client.Validate(context.Background(), ValidateRequest{
		LicenseKey: "RIRA-NONE-0000-0000",
	})
	if err != nil {
		t.Fatalf("Validate license_not_found returned unexpected error: %v", err)
	}
	if res.Valid || res.Reason != "license_not_found" {
		t.Fatalf("expected valid=false reason=license_not_found, got %+v", res)
	}

	// 2. Standalone VerifyValidationToken enforces StrictV2 (rejects v1) and tokenExpiresAt freshness.
	v1Tok := signPayloadToken(priv, ValidationTokenPrefix, SignedValidationPayload{
		LicenseKey:   "RIRA-V100-0000-0000",
		Valid:        true,
		Entitlements: []string{},
		IssuedAt:     now.Format(time.RFC3339),
		KeyID:        "ed25519:test",
	})
	if _, err := client.VerifyValidationToken(v1Tok); !errors.Is(err, ErrInvalidTokenFormat) {
		t.Fatalf("expected StrictV2 VerifyValidationToken to reject v1 token, got %v", err)
	}

	expiredV2 := signPayloadToken(priv, ValidationTokenPrefixV2, SignedValidationPayload{
		Version:        ValidationTokenPrefixV2,
		LicenseKey:     "RIRA-V200-0000-0000",
		Valid:          true,
		Entitlements:   []string{},
		IssuedAt:       now.Add(-10 * time.Minute).Format(time.RFC3339),
		TokenExpiresAt: now.Add(-2 * time.Minute).Format(time.RFC3339),
		KeyID:          "ed25519:test",
	})
	if _, err := client.VerifyValidationToken(expiredV2); !errors.Is(err, ErrValidationTokenExpired) {
		t.Fatalf("expected VerifyValidationToken to reject expired v2 token, got %v", err)
	}
}

func TestValidateRequireActivationProof(t *testing.T) {
	priv, _, info := testKeyPair("proof")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body ValidateRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if !body.RequireActivationProof || body.AutoActivate == nil || *body.AutoActivate || body.Nonce == "" || body.ActivationToken != "secret" || body.DeviceFingerprint != "fp" {
			t.Error("missing strict request fields")
		}
		now := time.Now().UTC()
		prefix := ValidationTokenPrefixV2
		if body.LicenseKey == "V1" {
			prefix = ValidationTokenPrefix
		}
		payload := SignedValidationPayload{Version: prefix, LicenseKey: body.LicenseKey, ProductID: body.ProductID, DeviceFingerprint: body.DeviceFingerprint, Nonce: body.Nonce,
			IssuedAt: now.Format(time.RFC3339), TokenExpiresAt: now.Add(time.Minute).Format(time.RFC3339), Valid: body.LicenseKey != "DENIED",
			DeviceActivation: DeviceActivationSummary{Bound: body.LicenseKey != "UNBOUND", ProofVerified: body.LicenseKey != "OLD" && body.LicenseKey != "DENIED"},
		}
		// The unsigned envelope always claims proof, even for an older server.
		_ = json.NewEncoder(w).Encode(ValidateResult{Valid: payload.Valid, DeviceActivation: DeviceActivationSummary{Bound: true, ProofVerified: true}, Token: signPayloadToken(priv, prefix, payload)})
	}))
	defer ts.Close()
	client, err := New(Config{BaseURL: ts.URL, ProductID: "prod", PublicKey: info.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	auto := true
	req := ValidateRequest{LicenseKey: "OK", DeviceFingerprint: "fp", ActivationToken: "secret", RequireActivationProof: true, AutoActivate: &auto}
	ctx := context.Background()
	if res, err := client.Validate(ctx, req); err != nil || !res.Valid || !res.DeviceActivation.ProofVerified {
		t.Fatalf("strict validation: %v", err)
	}
	for key, want := range map[string]error{"OLD": ErrValidationTokenMismatch, "UNBOUND": ErrValidationTokenMismatch, "V1": ErrInvalidTokenFormat} {
		req.LicenseKey = key
		if _, err := client.Validate(ctx, req); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", key, err, want)
		}
	}
	req.LicenseKey = "DENIED"
	if res, err := client.Validate(ctx, req); err != nil || res.Valid || res.DeviceActivation.ProofVerified {
		t.Fatalf("strict denial: %v", err)
	}
	req.LicenseKey = "OK"
	unsigned, _ := New(Config{BaseURL: ts.URL, ProductID: "prod"})
	if _, err := unsigned.Validate(ctx, req); err == nil {
		t.Error("accepted unsigned mode")
	}
	req.SkipSignatureCheck = true
	if _, err := client.Validate(ctx, req); err == nil {
		t.Error("accepted signature bypass")
	}
	req.SkipSignatureCheck = false
	client.setCachedActivationToken("OK", "fp", "secret")
	req.ActivationToken = ""
	if _, err := client.Validate(ctx, req); err == nil {
		t.Error("accepted cached activation token")
	}
}
