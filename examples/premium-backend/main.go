package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	rile "github.com/rizarudesu/RIRA-License/sdk/go"
)

type credentials struct {
	License     string `json:"licenseKey"`
	Fingerprint string `json:"deviceFingerprint"`
	Token       string `json:"activationToken"`
}

func reports(cfg rile.Config, samples []int64) (http.Handler, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.TrimSpace(cfg.WorkspaceID) == "" || strings.TrimSpace(cfg.ProductID) == "" || strings.TrimSpace(cfg.PublicKey) == "" || cfg.DisableSignatureValidation {
		return nil, errors.New("require HTTPS license endpoint, workspace, product and pinned public key")
	}
	cfg.StrictV2 = true
	if _, err := rile.New(cfg); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /report", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var c credentials
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || strings.TrimSpace(c.License) == "" || strings.TrimSpace(c.Fingerprint) == "" || strings.TrimSpace(c.Token) == "" {
			http.Error(w, "invalid request", 400)
			return
		}
		// Keep the SDK's activation cache scoped to this request, not the HTTP pool.
		client, err := rile.New(cfg)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		auto := false
		result, err := client.Validate(r.Context(), rile.ValidateRequest{LicenseKey: c.License, DeviceFingerprint: c.Fingerprint, ActivationToken: c.Token, AutoActivate: &auto, RequireActivationProof: true})
		if err != nil {
			http.Error(w, "validation unavailable", 503)
			return
		}
		if !result.Valid || !result.DeviceActivation.Bound || !result.DeviceActivation.ProofVerified || !rile.HasEntitlement(result.Entitlements, "premium.report") {
			http.Error(w, "forbidden", 403)
			return
		}
		var total int64
		for _, v := range samples {
			total += v
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]int64{"total": total})
	})
	return mux, nil
}

func main() {
	cfg := rile.Config{BaseURL: os.Getenv("RILE_URL"), WorkspaceID: os.Getenv("RILE_WORKSPACE"), ProductID: os.Getenv("RILE_PRODUCT"), PublicKey: os.Getenv("RILE_PUBLIC_KEY"), HTTPClient: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	// Replace these server-only example measurements with your own data source.
	handler, err := reports(cfg, []int64{19, 36, 73})
	if err != nil {
		log.Fatal(err)
	}
	srv := http.Server{Addr: ":8443", Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	log.Fatal(srv.ListenAndServeTLS(os.Getenv("TLS_CERT"), os.Getenv("TLS_KEY")))
}
