# RiraLicense

**Your Software. Your Licenses. Your Control.**

[![SDK License: MIT](https://img.shields.io/badge/SDK%20License-MIT-blue?style=flat-square)](sdk/LICENSE)

**Project Homepage:** [https://license.rira.web.id](https://license.rira.web.id)

RiraLicense is a self-hosted software licensing infrastructure platform by **RIRA Labs**. This public distribution repository provides:
- **Self-Hosted Docker Compose Stack (`docker-compose.onprem.yml`):** Pre-built container images (`ghcr.io/rizarudesu/rira-license-api` & `ghcr.io/rizarudesu/rira-license-app`), PostgreSQL 17, and Caddy reverse proxy.
- **Official client SDKs** for Go, TypeScript/JavaScript, React Native, Rust, Android C/C++ and .NET are licensed under **MIT** (`sdk/LICENSE`).

## Quick Start (Self-Hosted Docker Compose)

```bash
mkdir -p riralicense && cd riralicense
curl -fsSLO https://raw.githubusercontent.com/rizarudesu/RIRA-License/env/production/docker-compose.onprem.yml
curl -fsSLO https://raw.githubusercontent.com/rizarudesu/RIRA-License/env/production/Caddyfile.onprem
curl -fsSLO https://raw.githubusercontent.com/rizarudesu/RIRA-License/env/production/.env.onprem.example
cp .env.onprem.example .env

# Generate distinct 32-byte secrets for SESSION_SECRET, TOTP_ENCRYPTION_KEY, and LICENSE_SIGNING_KEY:
openssl rand -hex 32
```

Fill in `POSTGRES_PASSWORD`, `SESSION_SECRET`, `TOTP_ENCRYPTION_KEY`, and `LICENSE_SIGNING_KEY` inside `.env`, then pull and start:

```bash
docker compose -f docker-compose.onprem.yml pull
docker compose -f docker-compose.onprem.yml up -d
```

Open `http://localhost:8080` to complete first-run setup (`/setup`), create your workspace, issue API keys or `.lic` grants, and integrate the client SDKs.

## Official SDKs (MIT License)

- **TypeScript / JavaScript (`sdk/js/`):** [`@riralicense/sdk`](sdk/js/README.md)
- **Go (`sdk/go/`):** [`github.com/rizarudesu/RIRA-License/sdk/go`](sdk/go/README.md)
- [React Native and Expo (`@riralicense/react-native`)](sdk/react-native/README.md)
- [Rust (`riralicense`)](sdk/rust/README.md)
- [Android C/C++ (`rile.h`)](sdk/rust-ffi/README.md) · [JNI example](examples/android-ndk/README.md) · [Bahasa Indonesia](examples/android-ndk/README.id.md)
- [.NET (`RiraLicense`)](sdk/dotnet/README.md)

## Licensing & Ownership

- **Container Images (`rira-license-api`, `rira-license-app`):** Proprietary software distributed as free pre-built images for self-hosted Community Edition deployments — see [NOTICE](NOTICE).
- **Client SDKs (`sdk/`):** Open-source under the **MIT License** — see [sdk/LICENSE](sdk/LICENSE).
