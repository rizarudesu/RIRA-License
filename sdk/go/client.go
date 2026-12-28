// SPDX-License-Identifier: MIT
//
// RiraLicense — Official Go SDK
// Copyright (C) 2026 RiraLab — Rizaru Desu. All rights reserved.

package riralicense

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const defaultValidationMaxAge = 5 * time.Minute

// Config configures a RiraLicense API & offline verification client.
type Config struct {
	BaseURL                    string
	ProductID                  string
	WorkspaceID                string
	APIKey                     string
	PublicKey                  string
	DisableSignatureValidation bool
	StrictV2                   bool
	ValidationMaxAge           time.Duration
	HTTPClient                 *http.Client
	Timeout                    time.Duration
	Now                        func() time.Time
}

// Client interacts with RiraLicense HTTP endpoints and verifies Ed25519 tokens locally.
type Client struct {
	baseURL          string
	productID        string
	workspaceID      string
	apiKey           string
	pubKey           ed25519.PublicKey
	verifyOnline     bool
	strictV2         bool
	validationMaxAge time.Duration
	httpClient       *http.Client
	now              func() time.Time

	actMu            sync.RWMutex
	activationTokens map[string]string
}

// New constructs a RiraLicense Client. If Config.PublicKey is provided, it is validated immediately.
func New(cfg Config) (*Client, error) {
	var pub ed25519.PublicKey
	if strings.TrimSpace(cfg.PublicKey) != "" {
		parsed, err := ParsePublicKey(cfg.PublicKey)
		if err != nil {
			return nil, err
		}
		pub = parsed
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		httpClient = &http.Client{Timeout: timeout}
	}

	maxAge := cfg.ValidationMaxAge
	if maxAge <= 0 {
		maxAge = defaultValidationMaxAge
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Client{
		baseURL:          strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		productID:        strings.TrimSpace(cfg.ProductID),
		workspaceID:      strings.TrimSpace(cfg.WorkspaceID),
		apiKey:           strings.TrimSpace(cfg.APIKey),
		pubKey:           pub,
		verifyOnline:     len(pub) == ed25519.PublicKeySize && !cfg.DisableSignatureValidation,
		strictV2:         cfg.StrictV2,
		validationMaxAge: maxAge,
		httpClient:       httpClient,
		now:              nowFn,
		activationTokens: make(map[string]string),
	}, nil
}

// GetPublicKey fetches GET /api/v1/public-key from the RiraLicense server,
// scoping by Config.ProductID / Config.WorkspaceID when configured.
func (c *Client) GetPublicKey(ctx context.Context) (*PublicKeyInfo, error) {
	path := "/api/v1/public-key"
	q := url.Values{}
	if c.workspaceID != "" {
		q.Set("workspaceId", c.workspaceID)
	} else if c.productID != "" {
		q.Set("productId", c.productID)
	}
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var info PublicKeyInfo
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// Validate validates a license key (and device fingerprint) via POST /api/v1/validate.
// When PublicKey is configured, verifies the Ed25519 token signature, nonce, product/workspace/device claims,
// token expiration, and reconstructs the returned ValidateResult exclusively from verified signed claims.
func (c *Client) Validate(ctx context.Context, req ValidateRequest) (*ValidateResult, error) {
	key := strings.ToUpper(strings.TrimSpace(req.LicenseKey))
	fp := strings.TrimSpace(req.DeviceFingerprint)
	prodID := strings.TrimSpace(req.ProductID)
	if prodID == "" {
		prodID = c.productID
	}
	if prodID == "" {
		return nil, errors.New("riralicense: ProductID is required for validation")
	}

	nonce := strings.TrimSpace(req.Nonce)
	if c.verifyOnline && !req.SkipSignatureCheck && nonce == "" {
		var err error
		nonce, err = generateRandomNonceHex(16)
		if err != nil {
			return nil, err
		}
	}

	actToken := strings.TrimSpace(req.ActivationToken)
	if req.RequireActivationProof {
		if !c.verifyOnline || req.SkipSignatureCheck {
			return nil, errors.New("riralicense: activation proof requires signature verification")
		}
		if fp == "" || actToken == "" {
			return nil, errors.New("riralicense: activation proof requires a device fingerprint and explicit activation token")
		}
	} else if actToken == "" && fp != "" {
		actToken = c.getCachedActivationToken(key, fp)
	}

	payload := map[string]any{
		"productId":  prodID,
		"licenseKey": key,
	}
	if fp != "" {
		payload["deviceFingerprint"] = fp
	}
	if name := strings.TrimSpace(req.DeviceName); name != "" {
		payload["deviceName"] = name
	}
	if req.RequireActivationProof {
		payload["requireActivationProof"] = true
		payload["autoActivate"] = false
	} else if req.AutoActivate != nil {
		payload["autoActivate"] = *req.AutoActivate
	}
	if nonce != "" {
		payload["nonce"] = nonce
	}
	if actToken != "" {
		payload["activationToken"] = actToken
	}

	var res ValidateResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/validate", payload, &res); err != nil {
		return nil, err
	}

	if c.verifyOnline && !req.SkipSignatureCheck {
		if res.Token == "" {
			return nil, fmt.Errorf("%w: missing signed validation token", ErrInvalidTokenFormat)
		}
		allowed := []string{ValidationTokenPrefixV2}
		if !c.strictV2 && !req.RequireActivationProof {
			allowed = append(allowed, ValidationTokenPrefix)
		}
		var verified SignedValidationPayload
		prefix, err := verifyEd25519Token(c.pubKey, allowed, res.Token, &verified)
		if err != nil {
			return nil, err
		}

		if strings.ToUpper(strings.TrimSpace(verified.LicenseKey)) != key {
			return nil, fmt.Errorf("%w: licenseKey", ErrValidationTokenMismatch)
		}
		if fp != "" && strings.TrimSpace(verified.DeviceFingerprint) != fp {
			return nil, fmt.Errorf("%w: deviceFingerprint", ErrValidationTokenMismatch)
		}
		if c.workspaceID != "" && strings.TrimSpace(verified.WorkspaceID) != c.workspaceID {
			return nil, fmt.Errorf("%w: workspaceId", ErrValidationTokenMismatch)
		}
		if prefix == ValidationTokenPrefixV2 {
			isUnscopedNotFound := !verified.Valid && verified.Reason == "license_not_found" && verified.ProductID == "" && verified.ProductSlug == ""
			if !isUnscopedNotFound && verified.ProductID != prodID && verified.ProductSlug != prodID {
				return nil, fmt.Errorf("%w: productId", ErrValidationTokenMismatch)
			}
			if nonce != "" && verified.Nonce != nonce {
				return nil, fmt.Errorf("%w: nonce", ErrValidationTokenMismatch)
			}
		} else {
			if (verified.ProductID != "" || verified.ProductSlug != "") && verified.ProductID != prodID && verified.ProductSlug != prodID {
				return nil, fmt.Errorf("%w: productId", ErrValidationTokenMismatch)
			}
			if nonce != "" && verified.Nonce != "" && verified.Nonce != nonce {
				return nil, fmt.Errorf("%w: nonce", ErrValidationTokenMismatch)
			}
		}

		if err := c.verifyValidationTokenFreshness(prefix, &verified); err != nil {
			return nil, err
		}

		if res.Valid != verified.Valid {
			return nil, fmt.Errorf("%w: valid", ErrValidationTokenMismatch)
		}

		// Older servers may ignore requireActivationProof and sign a bound device without checking its token.
		if req.RequireActivationProof && verified.Valid && (!verified.DeviceActivation.Bound || !verified.DeviceActivation.ProofVerified) {
			return nil, fmt.Errorf("%w: activation proof", ErrValidationTokenMismatch)
		}

		// Reconstruct all security-critical fields exclusively from the cryptographically verified payload.
		res.Valid = verified.Valid
		res.Status = verified.Status
		res.LicenseType = verified.LicenseType
		res.WorkspaceID = verified.WorkspaceID
		res.ProductID = verified.ProductID
		res.ProductSlug = verified.ProductSlug
		res.DeviceActivation = verified.DeviceActivation
		res.Entitlements = verified.Entitlements
		res.ExpiresAt = verified.ExpiresAt
		res.Reason = verified.Reason
		res.KeyID = verified.KeyID
		res.Nonce = verified.Nonce
		res.IssuedAt = verified.IssuedAt
		res.TokenExpiresAt = verified.TokenExpiresAt
	}

	if !req.RequireActivationProof && res.ActivationToken != "" && fp != "" {
		c.setCachedActivationToken(key, fp, res.ActivationToken)
	}

	return &res, nil
}

func (c *Client) verifyValidationTokenFreshness(prefix string, verified *SignedValidationPayload) error {
	now := c.now().UTC()
	if verified.TokenExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, verified.TokenExpiresAt)
		if err != nil {
			return fmt.Errorf("%w: tokenExpiresAt", ErrInvalidTokenFormat)
		}
		if now.After(exp.UTC().Add(defaultClockSkew)) {
			return ErrValidationTokenExpired
		}
		return nil
	}
	if prefix == ValidationTokenPrefixV2 {
		return fmt.Errorf("%w: missing tokenExpiresAt", ErrInvalidTokenFormat)
	}
	if c.validationMaxAge > 0 && verified.IssuedAt != "" {
		issued, err := time.Parse(time.RFC3339, verified.IssuedAt)
		if err != nil {
			return fmt.Errorf("%w: issuedAt", ErrInvalidTokenFormat)
		}
		if now.Sub(issued.UTC()) > c.validationMaxAge+defaultClockSkew {
			return ErrValidationTokenExpired
		}
	}
	return nil
}

// Activate binds a device fingerprint to a license via POST /api/v1/activate.
func (c *Client) Activate(ctx context.Context, req ActivateRequest) (*ActivateResult, error) {
	req.LicenseKey = strings.ToUpper(strings.TrimSpace(req.LicenseKey))
	req.DeviceFingerprint = strings.TrimSpace(req.DeviceFingerprint)
	req.DeviceName = strings.TrimSpace(req.DeviceName)
	if strings.TrimSpace(req.ProductID) == "" {
		req.ProductID = c.productID
	}
	if strings.TrimSpace(req.ProductID) == "" {
		return nil, errors.New("riralicense: ProductID is required for activation")
	}

	var res ActivateResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/activate", req, &res); err != nil {
		return nil, err
	}
	if res.ActivationToken != "" && req.DeviceFingerprint != "" {
		c.setCachedActivationToken(req.LicenseKey, req.DeviceFingerprint, res.ActivationToken)
	}
	return &res, nil
}

// Deactivate unbinds a device fingerprint from a license via POST /api/v1/deactivate.
func (c *Client) Deactivate(ctx context.Context, req DeactivateRequest) (*DeactivateResult, error) {
	req.LicenseKey = strings.ToUpper(strings.TrimSpace(req.LicenseKey))
	req.DeviceFingerprint = strings.TrimSpace(req.DeviceFingerprint)
	if strings.TrimSpace(req.ProductID) == "" {
		req.ProductID = c.productID
	}
	if strings.TrimSpace(req.ProductID) == "" {
		return nil, errors.New("riralicense: ProductID is required for deactivation")
	}
	if strings.TrimSpace(req.ActivationToken) == "" {
		req.ActivationToken = c.getCachedActivationToken(req.LicenseKey, req.DeviceFingerprint)
	}

	var res DeactivateResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/deactivate", req, &res); err != nil {
		return nil, err
	}
	c.clearCachedActivationToken(req.LicenseKey, req.DeviceFingerprint)
	return &res, nil
}

// VerifyOfflineToken verifies a `.lic` JSON bundle or raw `rira_lic_v1` token using the client's PublicKey.
func (c *Client) VerifyOfflineToken(tokenOrBundle string, opts VerifyOfflineOptions) (*OfflineGrantPayload, error) {
	if strings.TrimSpace(opts.ProductID) == "" {
		opts.ProductID = c.productID
	}
	if strings.TrimSpace(opts.WorkspaceID) == "" {
		opts.WorkspaceID = c.workspaceID
	}
	return VerifyOfflineGrant(c.pubKey, tokenOrBundle, opts)
}

// VerifyValidationToken verifies a signed validation token (`rira_val_v2` or legacy `rira_val_v1` unless StrictV2 is enabled)
// using the client's PublicKey, including token freshness checks.
func (c *Client) VerifyValidationToken(token string) (*SignedValidationPayload, error) {
	if len(c.pubKey) == 0 {
		return nil, ErrMissingPublicKey
	}
	allowed := []string{ValidationTokenPrefixV2}
	if !c.strictV2 {
		allowed = append(allowed, ValidationTokenPrefix)
	}
	var payload SignedValidationPayload
	prefix, err := verifyEd25519Token(c.pubKey, allowed, token, &payload)
	if err != nil {
		return nil, err
	}
	if err := c.verifyValidationTokenFreshness(prefix, &payload); err != nil {
		return nil, err
	}
	return &payload, nil
}

// HasEntitlement checks whether entitlement is present in entitlements.
func HasEntitlement(entitlements []string, entitlement string) bool {
	return slices.Contains(entitlements, entitlement)
}

func (c *Client) getCachedActivationToken(key, fp string) string {
	c.actMu.RLock()
	defer c.actMu.RUnlock()
	return c.activationTokens[key+"|"+fp]
}

func (c *Client) setCachedActivationToken(key, fp, tok string) {
	c.actMu.Lock()
	defer c.actMu.Unlock()
	c.activationTokens[key+"|"+fp] = tok
}

func (c *Client) clearCachedActivationToken(key, fp string) {
	c.actMu.Lock()
	defer c.actMu.Unlock()
	delete(c.activationTokens, key+"|"+fp)
}

func generateRandomNonceHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, dst any) error {
	if c.baseURL == "" {
		return errors.New("riralicense: BaseURL is required")
	}

	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{Status: resp.StatusCode}
		_ = json.Unmarshal(respBytes, apiErr)
		return apiErr
	}

	if dst != nil && len(respBytes) > 0 {
		return json.Unmarshal(respBytes, dst)
	}
	return nil
}
