package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	rile "github.com/rizarudesu/RIRA-License/sdk/go"
)

func TestReport(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rile.ValidateRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil || !req.RequireActivationProof || req.AutoActivate == nil || *req.AutoActivate || req.Nonce == "" || req.ProductID != "prod" {
			t.Error("unsafe validation request")
			w.WriteHeader(400)
			return
		}
		valid := !revoked.Load() && req.ActivationToken == "secret"
		claims := rile.SignedValidationPayload{Version: rile.ValidationTokenPrefixV2, WorkspaceID: "ws", ProductID: "prod", LicenseKey: req.LicenseKey, DeviceFingerprint: req.DeviceFingerprint, Nonce: req.Nonce, Valid: valid, DeviceActivation: rile.DeviceActivationSummary{Bound: true, ProofVerified: req.LicenseKey != "OLD"}, IssuedAt: time.Now().UTC().Format(time.RFC3339), TokenExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}
		if req.LicenseKey != "FREE" {
			claims.Entitlements = []string{"premium.report"}
		}
		raw, _ := json.Marshal(claims)
		enc := base64.RawURLEncoding.EncodeToString
		token := claims.Version + "." + enc(raw) + "." + enc(ed25519.Sign(priv, raw))
		json.NewEncoder(w).Encode(rile.ValidateResult{Valid: valid, Token: token, Entitlements: []string{"premium.report"}})
	}))
	defer upstream.Close()
	cfg := rile.Config{BaseURL: upstream.URL, WorkspaceID: "ws", ProductID: "prod", HTTPClient: upstream.Client()}
	if _, err := reports(cfg, nil); err == nil {
		t.Fatal("accepted unsigned config")
	}
	cfg.PublicKey = base64.StdEncoding.EncodeToString(pub)
	h, err := reports(cfg, []int64{4, 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key, token string
		code       int
	}{{"FREE", "secret", 403}, {"OLD", "secret", 503}, {"PAID", "", 400}, {"PAID", "bad", 403}, {"PAID", "secret", 200}, {"PAID", "secret", 403}} {
		body, _ := json.Marshal(credentials{tc.key, "phone", tc.token})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "https://backend/report", strings.NewReader(string(body))))
		if w.Code != tc.code || strings.Contains(w.Body.String(), `"total":9`) != (tc.code == 200) {
			t.Errorf("%s: expected %d, got %d %s", tc.key, tc.code, w.Code, w.Body.String())
		}
		if tc.code == 200 {
			revoked.Store(true)
		}
	}
}
