# NSID — Self-Hosted OpenID Connect (OIDC 1.0) & OAuth 2.1 Identity Provider

**NSID** is a complete, 100% self-hosted, **zero-external-API** Identity Provider and OAuth 2.1 Authorization Server modeled after Google Identity ("Sign in with NSID" + Developer Console + User Account Portal + Super Admin Control Plane).

Full Software Requirements Specification: [docs/SRS.md](docs/SRS.md)

---

## Core Capabilities

- **Full OpenID Connect 1.0 & OAuth 2.1 Engine**
  - Discovery (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`)
  - Asymmetric **JWKS** (`/oauth2/jwks.json`) with **RS256 & ES256**, AES-256-GCM private key encryption at rest, and **zero-downtime key rotation**
  - Authorization Code Flow + mandatory **PKCE (`S256`)**, `state`, `nonce`, `at_hash`, `max_age`, `login_hint`, `prompt=none | login | consent | select_account`
  - **Pushed Authorization Requests (PAR, RFC 9126)** (`/oauth2/par`)
  - **Authorization Code Replay Protection** (replaying a code revokes all tokens from that grant)
  - **Refresh Token Rotation + Reuse Detection** (reusing a rotated token revokes the entire token family)
  - **Client Credentials (M2M)**, **Device Authorization Grant (RFC 8628)**, **UserInfo**, **Token Introspection (RFC 7662)**, **Token Revocation (RFC 7009)**, **RP-Initiated Logout**, and optional **Dynamic Client Registration (RFC 7591)**
- **Google-Grade Hosted Identity UI**
  - Sign-In, Sign-Up, **Multi-Account Browser Chooser**, OAuth Consent Screen, offline **TOTP 2FA** (local SVG QR codes + 10 single-use recovery codes), Device Verification (`/device`), and User Account Portal (`/account`)
- **Multi-Tenant Developer Console (`/developer`)**
  - Self-service OAuth client registration (`web`, `spa`, `native`, `m2m`, `device`)
  - **Zero-Downtime Dual Client Secret Rotation** (up to 3 concurrent active secrets)
  - Copy-paste integration code snippets for **NextAuth/Auth.js**, **Node.js (`openid-client`)**, **Python (`Authlib`)**, and **cURL**
  - Per-client analytics and live audit logs
- **Super Admin Console (`/admin`)**
  - One-click **JWKS Key Rotation**, User & Client Governance (Verified & First-Party Trusted badges), System Audit Trail, and Built-In **Local Email Outbox** (zero-SMTP operation!)
- **Production Scalability & Security**
  - Dual storage adapter: zero-config **SQLite (WAL)** locally or **PostgreSQL 16** for horizontal HA
  - Dual rate-limiter adapter: **In-Memory sliding window** locally or **Redis 7 atomic Lua sliding window** across load-balanced nodes
  - Ready-to-deploy **Nginx Load Balancer (`least_conn`)** + 2x stateless replicas via `docker-compose.yml`

---

## Quick Start (Zero-Config Free Local Mode — SQLite + In-Memory)

```bash
# 1. Install dependencies
npm install

# 2. Build frontend & backend
npm run build

# 3. Start NSID OIDC Provider (http://localhost:4000)
npm start

# 4. In a second terminal, start the Demo Relying Party App (http://localhost:4100)
npm run start:demo
```

### Default First-Boot Credentials (Dev)
- **Admin Email:** `admin@nsid.local`
- **Admin Password:** `Admin@NSID2026!`
- **NSID Portal & Console:** `http://localhost:4000`
- **OIDC Discovery:** `http://localhost:4000/.well-known/openid-configuration`
- **Live Demo Client App:** `http://localhost:4100`

*(Copy `.env.example` to `.env` to customize `PROVIDER_NAME`, `ISSUER_URL`, `MASTER_ENCRYPTION_KEY`, SMTP, or PostgreSQL/Redis.)*

---

## Production High-Availability Deployment (Load Balanced)

```bash
# Generate a strong 64-hex-char master encryption key
export MASTER_ENCRYPTION_KEY=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")

# Launch Nginx LB (port 8080) + 2x stateless NSID nodes + PostgreSQL 16 + Redis 7 + Demo App
docker compose up --build -d
```

- **Load-Balanced NSID Issuer:** `http://localhost:8080`
- **Health Probes:** `GET /healthz`, `GET /readyz`, `GET /metrics` (Prometheus)

---

## Running Automated OIDC Compliance & Security Tests

```bash
npm test
```
