# Changelog

All notable changes to **RiraLicense** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- React Native, Rust and .NET client SDKs with device activation, signed validation and offline Ed25519 grant verification.
- Shared Go-signed test vectors, integration guides and tests for all three new SDKs.
- Android C and C++ bindings (`rile.h`) with a JNI demo, plus Go activation proof checks for protected backend operations.

## [1.0.0] - 2026-11-29

### Added
- **Core Licensing Engine (`server/`)**
  - PostgreSQL 17 schema and 20 embedded SQL migrations (`000001`–`000020`) covering users, sessions, workspaces, products (`require_device_binding`, `allow_client_deactivation`), licenses (`PERPETUAL`, `SUBSCRIPTION`, `TRIAL`), device activations (with `token_hash`), hourly validation stats, licensing audit logs, API keys, webhooks, webhook delivery logs, and licensing settings.
  - Cryptographic `RIRA-XXXX-XXXX-XXXX` license key generation (`server/internal/crypto`) and batch license issuance (`1`–`100` keys per transaction).
  - Row-locked (`SELECT ... FOR UPDATE`) device activation enforcement (`activationsMax`) with one-time `activationToken` proof, and fast-path public `POST /api/v1/validate` (row-locked only on new `autoActivate` binds) with per-IP/key rate limiting (`ratelimit.LicensingLimiters`).
  - Per-workspace HKDF-SHA256 Ed25519 asymmetric cryptography (`GET /api/v1/public-key`, `rira_lic_v1` signed `.lic` offline license grants via `POST /api/v1/licenses/{id}/offline-grant`, and verifiable `rira_val_v2` validation response tokens with anti-replay `nonce` & `tokenExpiresAt`), configurable via dedicated `LICENSE_SIGNING_KEY`.
  - Async bounded-worker webhook dispatcher with HMAC-SHA256 signatures (`X-Rira-Signature`, `X-Rira-Timestamp`, `X-Rira-Event`, `X-Rira-Delivery`), SSRF private-IP/DNS-rebinding protection (`ALLOW_PRIVATE_WEBHOOK_URLS=false` default), retry on `5xx`/network failure, synchronous `POST /api/v1/webhooks/{id}/test` ping, and persistent delivery logs.
  - Scoped workspace API keys (`rira_sk_...`) with least-privilege permission validation (`products:*`, `licenses:*`, `activations:*`, `audit:read`).
  - Stale device heartbeat auto-release (`staleDeviceTtlDays`) during maintenance sweeps and manual `POST /api/v1/activations/release-stale`, plus `license.expired` audit and webhook emission on expiration sweeps.
- **Control Plane UI (`saas/`)**
  - Neo-Brutalist Svelte 5 + Tailwind CSS 4 console featuring Overview Dashboard with 14-day validation trends, Products & Entitlements management, Licenses lifecycle management (issue, batch issue, edit, suspend/reactivate, renew, revoke, `.lic` grant generator, CSV export), Device Activations + Validation API Tester, Audit Log Explorer, Workspace Settings (API keys, webhooks + delivery logs, stale heartbeat TTL, Ed25519 PEM), and Platform Super Admin Console.
- **Official Client SDKs (`sdk/`)**
  - `@riralicense/sdk` (`sdk/js/`): Zero-dependency TypeScript/JavaScript SDK using WebCrypto Ed25519 & `fetch` across Node.js, Bun, Deno, Workers, and browsers.
  - `riralicense-go` (`sdk/go/`): Zero-dependency Go client SDK using standard library `net/http`, `crypto/ed25519`, `crypto/x509`, and `crypto/hmac`.
- **On-Premise Stack, Landing Page & CI/CD**
  - Full-stack Docker Compose (`docker-compose.onprem.yml`, `Caddyfile.onprem`, `server/Dockerfile`, `saas/Dockerfile`, `saas/nginx.conf`, `.env.onprem.example`) and Community Edition first-run setup (`/api/v1/setup`).
  - Automated CI workflow (`.github/workflows/ci.yml`) running Go `vet`/`test -race`, PostgreSQL 17 integration tests (`-tags=integration`), SDK tests/builds, and frontend checks/builds, plus multi-arch GHCR release workflow (`.github/workflows/release-images.yml`).
  - Landing page SEO essentials (`canonical`, `robots.txt`, `sitemap.xml`).
