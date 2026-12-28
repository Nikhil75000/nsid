# Software Requirements Specification (SRS)
## Self-Hosted Enterprise OpenID Connect (OIDC) & OAuth 2.1 Identity Provider
**Project Codename:** `NSID` *(100% White-Label / Configurable Brand Name)*  
**Version:** 1.0.0  
**Status:** Draft for Review  
**Standard Alignment:** IEEE 830 / ISO/IEC/IEEE 29148, OpenID Connect Core 1.0, OAuth 2.1, RFC 6749, RFC 7636, RFC 7515–7519, RFC 7009, RFC 7662, RFC 8414, RFC 8628, RFC 9126  

---

## 1. Introduction

### 1.1 Purpose
This document defines the complete functional, security, architectural, performance, scalability, and operational requirements for **NSID** — a self-hosted, open-source, zero-external-API **OpenID Connect (OIDC) Identity Provider** and **OAuth 2.0/2.1 Authorization Server** modeled after Google Identity ("Sign in with Google" + Google Cloud OAuth Console).

The platform is designed to:
1. Run **100% free of cost** with **zero dependency on third-party SaaS APIs** (no Auth0, Clerk, Okta, Firebase, Twilio, or mandatory paid email providers).
2. Be deployed and fully owned by the operator for personal/internal projects.
3. Operate as a **multi-tenant Developer Identity Platform**, allowing external developers or organizations to register applications, obtain `client_id` / `client_secret`, configure redirect URIs and scopes, and integrate standard OIDC authentication into any web, mobile, SPA, CLI, or backend application.

### 1.2 Scope
The system comprises five tightly integrated subsystems:
1. **OIDC / OAuth 2.1 Protocol Engine** (Discovery, JWKS, Authorize, PAR, Token, UserInfo, Introspect, Revoke, Device Flow, RP-Initiated Logout, Dynamic Client Registration).
2. **Hosted Identity & Account UI** (Sign-In, Sign-Up, Google-style Multi-Account Chooser, OAuth Consent Screen, TOTP 2FA, Device Verification, Email Verification, Password Reset, and Self-Service User Account Portal).
3. **Developer Console** (Project/Client Management, Dual-Secret Rotation, Redirect URI & Scope Configuration, Branding, Integration Code Generators, Per-Client Analytics).
4. **Super Admin Console** (JWKS Key Rotation, User & Client Governance, First-Party Trusted App Flags, Audit Log Explorer, Rate-Limit Telemetry, Built-in Local Email Outbox).
5. **Reference Demo Client App (Relying Party)** (A standalone sample web app proving live end-to-end "Sign in with NSID" via Authorization Code + PKCE).

### 1.3 Definitions, Acronyms, and Abbreviations
| Term | Definition |
| :--- | :--- |
| **OIDC** | OpenID Connect 1.0 — identity layer on top of OAuth 2.0 |
| **OP / IdP** | OpenID Provider / Identity Provider (this system) |
| **RP / Client** | Relying Party / OAuth Client Application consuming this IdP |
| **PKCE** | Proof Key for Code Exchange (RFC 7636) |
| **PAR** | Pushed Authorization Requests (RFC 9126) |
| **JWKS** | JSON Web Key Set (RFC 7517) used to publish public signing keys |
| **TOTP** | Time-based One-Time Password (RFC 6238) for 2FA |
| **TTL** | Time-To-Live (token/session expiration window) |
| **HA** | High Availability (multi-replica, load-balanced deployment) |

---

## 2. Overall Architecture & Design Philosophy

### 2.1 Zero-External-API & Free-Forever Guarantee
Every feature operates completely locally within the operator's infrastructure:
- **Cryptography & Signing:** Native Node.js `node:crypto` + audited pure-JS `jose` for RS256 and ES256 asymmetric key generation, JWT signing, and AES-256-GCM encryption at rest.
- **Password Hashing:** Memory-hard `scrypt` via native `node:crypto` (`N=32768, r=8, p=1`, random 16-byte salt, constant-time `timingSafeEqual`). Zero native C++ build toolchains required.
- **MFA / 2FA:** Native RFC 6238 TOTP generator/verifier + pure-JS SVG QR code renderer (no external QR image API) + 10 single-use hashed recovery codes.
- **Email Delivery:** Built-in **Self-Hosted Outbox Mode** (persists verification/reset emails in DB and surfaces them in the Admin/Dev Outbox UI for zero-config deployments) + optional **Standard SMTP Adapter** (works with any self-hosted Postfix/Stalwart/Mailpit or free SMTP relay).
- **Avatars:** Local deterministic SVG initials generator + optional user-provided URL/data.

### 2.2 Dual-Mode Persistence & Horizontal Scaling Architecture
To satisfy both **zero-cost instant local/single-VPS execution** and **enterprise load-balanced production clusters**, the backend uses a strict **Storage & Cache Adapter Pattern**:

```
                        ┌────────────────────────────────────┐
                        │   Nginx / Caddy Load Balancer      │
                        │  TLS · HTTP/2 · Edge Rate Limit    │
                        │  least_conn · /readyz Healthcheck  │
                        └─────────┬───────────────┬──────────┘
                                  │               │
                    ┌─────────────▼───────┐ ┌─────▼───────────────┐
                    │  OIDC Node 1        │ │  OIDC Node 2..N     │
                    │  Fastify + React UI │ │  Fastify + React UI │
                    │  (100% Stateless)   │ │  (100% Stateless)   │
                    └──────────┬──────────┘ └──────────┬──────────┘
                               │                       │
                 ┌─────────────┴───────────┬───────────┴─────────────┐
                 ▼                         ▼                         ▼
      ┌────────────────────┐    ┌────────────────────┐    ┌────────────────────┐
      │ Persistence Layer  │    │ Cache & Rate Limit │    │ Observability      │
      │ • Dev: SQLite WAL  │    │ • Dev: In-Memory   │    │ • Pino JSON Logs   │
      │ • Prod: Postgres16 │    │ • Prod: Redis 7    │    │ • /metrics (Prom)  │
      └────────────────────┘    └────────────────────┘    └────────────────────┘
```

- **Stateless Application Tier:** No session, authorization code, PKCE verifier, or rate-limit counter is pinned to a single process in production mode. Any node behind the load balancer can serve any request without sticky sessions.
- **Single-Origin Hosting:** The Fastify server serves the compiled React SPA in production mode, eliminating cross-origin cookie issues (`SameSite=Lax`, `HttpOnly`, `Secure`) and simplifying containerized deployments.

### 2.3 Technology Stack
| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| **Runtime** | Node.js 24 LTS + TypeScript 5 | Native `node:sqlite`, `node:crypto`, high async throughput |
| **HTTP Server** | Fastify 5 | Benchmark-leading throughput, native schema validation, `trustProxy`, Pino logging |
| **Crypto / JOSE** | `jose` + `node:crypto` | Spec-compliant JWS/JWT/JWKS (RS256, ES256) with zero native build risk |
| **Database** | SQLite (via `node:sqlite` WAL) / PostgreSQL 16 (`pg`) | Instant zero-config local/VPS + horizontal production HA |
| **Distributed Cache** | In-Memory LRU / Redis 7 (`ioredis` + Lua scripts) | Atomic sliding-window rate limiting & single-use auth code locks |
| **Frontend UI** | React 19 + TypeScript + Vite + Tailwind CSS | Responsive, accessible, Google-caliber UI with dark/light theme |
| **Load Balancer** | Nginx (`least_conn`, health checks, rate limiting) | Industry-standard, free, battle-tested reverse proxy & LB |
| **Containerization** | Docker + Docker Compose | One-command multi-node HA cluster deployment |
| **Testing** | Vitest + Supertest / Fastify Inject | Automated protocol conformance, security & edge-case test suite |

---

## 3. Functional Requirements

### 3.1 OIDC & OAuth 2.1 Protocol Endpoints

#### FR-01: Discovery & Metadata (`GET /.well-known/openid-configuration`)
- Must return valid JSON conforming to OpenID Connect Discovery 1.0 and RFC 8414.
- Must advertise exact `issuer`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`, `revocation_endpoint`, `introspection_endpoint`, `end_session_endpoint`, `pushed_authorization_request_endpoint`, `device_authorization_endpoint`, `registration_endpoint`.
- Must advertise supported `response_types_supported`, `grant_types_supported`, `subject_types_supported`, `id_token_signing_alg_values_supported` (`RS256`, `ES256`), `scopes_supported`, `token_endpoint_auth_methods_supported`, `code_challenge_methods_supported` (`S256`), `claims_supported`, and `claims_parameter_supported`.
- Must include `Cache-Control: public, max-age=3600` and CORS headers (`Access-Control-Allow-Origin: *`).

#### FR-02: JSON Web Key Set (`GET /.well-known/jwks.json`)
- Must publish only **public** JWK parameters (`kty`, `kid`, `use: "sig"`, `alg`, `n`/`e` for RSA or `crv`/`x`/`y` for EC). Private key material MUST NEVER leave the database unencrypted or appear in API responses.
- Must include both the **currently active signing key** and any **retiring keys** still within their grace period (e.g., max token TTL + buffer) to guarantee zero-downtime rotation.
- Must support `ETag` and `Cache-Control` headers.

#### FR-03: Authorization Endpoint (`GET /oauth2/authorize` & `POST /oauth2/authorize`)
- Validates `client_id` and exact `redirect_uri` **before** issuing any redirect. If `client_id` or `redirect_uri` is invalid, the server MUST display a safe error page directly on the IdP and MUST NOT redirect.
- Supports `response_type=code` and optional `request_uri` (from PAR).
- Enforces **PKCE (`S256`)**:
  - **Mandatory** for all Public clients (SPA, Mobile, Desktop).
  - **Supported** (and optionally enforced per client) for Confidential clients.
  - `code_challenge_method=plain` is rejected by default.
- Supports standard OIDC parameters:
  - `scope` (must contain `openid` for OIDC ID token issuance; supports `profile`, `email`, `phone`, `address`, `offline_access`, and custom API scopes).
  - `state` (opaque CSRF value echoed verbatim).
  - `nonce` (embedded verbatim in issued `id_token`).
  - `prompt`:
    - `none`: Silent authentication; never shows UI; redirects with `error=login_required` or `error=consent_required` if interaction is needed.
    - `login`: Forces fresh authentication regardless of existing session.
    - `consent`: Forces explicit user consent screen.
    - `select_account`: Displays Google-style multi-account chooser even if one account is signed in.
  - `max_age`: Forces re-authentication if `(now - session.auth_time) > max_age`; requires `auth_time` claim in `id_token`.
  - `login_hint`: Pre-populates email/username field on the login form.
- Issues single-use, cryptographically random authorization code (256-bit entropy), stored hashed in DB/Redis with a **60-second TTL**.

#### FR-04: Pushed Authorization Requests (`POST /oauth2/par`)
- Conforms to RFC 9126: clients authenticate and POST authorization parameters directly to `/oauth2/par`, receiving `{ request_uri: "urn:ietf:params:oauth:request_uri:...", expires_in: 60 }`.
- Single-use `request_uri` is consumed at `/oauth2/authorize`, protecting parameters from browser tampering or URL length limits.

#### FR-05: Token Endpoint (`POST /oauth2/token`)
- Must set `Cache-Control: no-store` and `Pragma: no-cache` on all responses.
- Supports client authentication via `client_secret_basic` (HTTP Basic), `client_secret_post`, or `none` (public clients with PKCE).
- Supports grant types:
  1. **`authorization_code`**:
     - Atomically consumes auth code. **Replay protection:** If the code was already consumed, immediately revokes ALL access and refresh tokens issued from that authorization grant and logs a `CRITICAL` security event.
     - Validates `client_id`, exact `redirect_uri` match with authorization request, and PKCE `SHA256(code_verifier) === code_challenge`.
     - Returns `access_token` (signed JWT), `token_type: "Bearer"`, `expires_in`, `scope`, `id_token` (if `openid` scope granted, including `at_hash`, `nonce`, `auth_time`, `azp`), and `refresh_token` (if `offline_access` scope granted and client allows `refresh_token` grant).
  2. **`refresh_token`**:
     - **Rotation + Reuse Detection:** Issues a brand-new `refresh_token` and marks the previous one as `rotated`. If a previously rotated or revoked refresh token is presented again, **immediately revokes the entire token family** (all descendant refresh and access tokens) to contain theft.
     - Supports scope down-scoping (cannot escalate beyond original granted scopes).
  3. **`client_credentials`**:
     - Confidential M2M clients only; issues short-lived signed JWT `access_token` with `sub = client_id` and granted custom scopes (no `id_token`, no `refresh_token`).
  4. **`urn:ietf:params:oauth:grant-type:device_code`**:
     - Implements RFC 8628 polling semantics (`authorization_pending`, `slow_down`, `access_denied`, `expired_token`).

#### FR-06: UserInfo Endpoint (`GET /oauth2/userinfo` & `POST /oauth2/userinfo`)
- Validates Bearer `access_token` (signature via JWKS, `exp`, `iss`, not revoked, contains `openid` scope).
- Returns strictly scope-filtered claims:
  - `openid`: `sub`
  - `profile`: `name`, `given_name`, `family_name`, `preferred_username`, `picture`, `updated_at`
  - `email`: `email`, `email_verified`
  - `phone`: `phone_number`, `phone_number_verified`
  - `address`: `address`
- Returns `401 Unauthorized` with `WWW-Authenticate: Bearer error="invalid_token"` on invalid/expired/revoked tokens.

#### FR-07: Token Introspection (`POST /oauth2/introspect`) — RFC 7662
- Requires authenticated client credentials.
- Verifies token signature, expiration, and revocation table status.
- Prevents cross-client snooping: only the client that owns the token (or an authorized resource server client) receives `active: true` with metadata (`sub`, `client_id`, `scope`, `exp`, `iat`, `jti`, `token_type`). Otherwise returns `{ "active": false }`.

#### FR-08: Token Revocation (`POST /oauth2/revoke`) — RFC 7009
- Accepts `token` and optional `token_type_hint` (`access_token` | `refresh_token`).
- Revoking a refresh token revokes the entire token family; revoking an access token adds its `jti` to the revocation store until its `exp`.
- Always returns HTTP `200 OK` for invalid/already-revoked tokens per RFC 7009 to prevent token probing.

#### FR-09: RP-Initiated Logout (`GET /oauth2/logout` & `POST /oauth2/logout`)
- Accepts `id_token_hint`, `post_logout_redirect_uri`, `state`, and `client_id`.
- Validates `post_logout_redirect_uri` against the client's registered list.
- If `id_token_hint` is valid and matches the active user, terminates session and redirects cleanly. Otherwise prompts the user with a logout confirmation screen to prevent Logout CSRF attacks.

#### FR-10: Device Authorization Grant (`POST /oauth2/device_authorization` & `/device`)
- Generates a high-entropy `device_code` and a human-friendly 8-character `user_code` (e.g., `WDJB-MJHT`, excluding ambiguous characters `0/O/1/I/L`).
- Provides `/device` verification page where a signed-in user enters `user_code` and approves or denies the device.

#### FR-11: Dynamic Client Registration (`POST /oauth2/register`) — RFC 7591
- Admin-toggleable endpoint protected by an Initial Access Token (or Admin bearer token) allowing programmatic OIDC client provisioning.

---

### 3.2 Identity, User Portal & Hosted Auth UI

#### FR-12: Authentication & Multi-Account Sessions
- Sign-Up with email, password strength validation (min 10 chars, breach/common-pattern check), full name, and optional username.
- Sign-In with email/username + password, followed by TOTP 2FA challenge if enabled.
- **Google-Style Multi-Account Browser Session:** Users can stay signed into multiple accounts simultaneously in the same browser (`nsid_browser_session` linking multiple authenticated account sessions) and switch accounts on the Account Chooser screen (`/select-account` or `prompt=select_account`).
- Email verification & forgot/reset password workflows using 256-bit single-use hashed tokens (15-minute expiry for reset, 24-hour for verification).

#### FR-13: OAuth Consent Screen
- Displays requesting application's Name, Logo, Homepage/Privacy links, Verified/First-Party badge, and human-readable descriptions of every requested scope.
- Allows **Approve** or **Deny** (`error=access_denied`).
- Persists user consent grants (`user_consents` table) so repeat logins for already-approved scopes do not nag the user unless `prompt=consent` or new scopes are requested.
- First-Party Trusted clients (configured by Super Admin) may skip the consent screen automatically.

#### FR-14: User Account Portal (`/account`)
- **Profile Management:** Update name, username, phone, avatar URL, address.
- **Security & MFA:** Change password (revokes other sessions optionally), enroll TOTP 2FA with locally rendered SVG QR code + secret key copy + 10 one-time recovery codes, disable 2FA (requires password + TOTP/recovery code).
- **Active Sessions:** Lists all active browser/device sessions (IP, User-Agent, created time, last active time) with one-click individual revoke or "Sign out of all other devices."
- **Connected Apps (Third-Party Access):** Lists all OAuth/OIDC apps granted access, exact scopes granted, and one-click "Revoke Access" (deletes consent + revokes all active refresh & access tokens for that user+client).
- **Personal Security Log:** Chronological feed of sign-ins, failed attempts, 2FA changes, consent approvals, and password changes.

---

### 3.3 Multi-Tenant Developer Console (`/developer`)

#### FR-15: Self-Service Client Registration & Management
- Configurable policy (`ALLOW_SELF_SERVICE_DEVELOPERS=true` by default) allowing any verified user to create and manage OAuth2/OIDC applications for their own projects.
- Each Client configuration supports:
  - Client Name, Description, Logo URL, Homepage URL, Privacy Policy URL, Terms of Service URL
  - Client Type (`web` confidential, `spa` public, `native` public, `m2m` confidential, `device` public)
  - Allowed Redirect URIs (validated strictly) & Post-Logout Redirect URIs
  - Allowed Grant Types & Allowed Scopes (standard + custom API scopes)
  - Token Lifetimes (Access Token TTL, ID Token TTL, Refresh Token TTL — bounded by system min/max)
  - Subject Type (`public` immutable UUID vs `pairwise` client-scoped salted hash to prevent cross-app correlation)
  - Require PKCE toggle (locked `true` for public clients)
- **Zero-Downtime Dual Client Secret Rotation:**
  - Secrets are prefixed (`nsid_sec_...`), shown **only once** at generation, and stored as salted hashes.
  - Developers can generate a **Secondary Secret** while the Primary remains active, deploy the new secret to their app, and then revoke the Primary secret without downtime.
- **Copy-Paste Integration Guide:** Auto-populated snippets for Discovery URL, Client ID, NextAuth/Auth.js, Node/Express (`openid-client`), Python (`authlib`), Go (`go-oidc`), and raw PKCE cURL commands.
- **Per-Client Analytics:** Real-time counts of active grants, logins (24h/7d/30d), token exchanges, and recent OAuth error logs.

---

### 3.4 Super Admin Console (`/admin`)

#### FR-16: Platform Governance & Operations
- **JWKS Signing Key Management:** View active & retiring keys (`kid`, `alg`, `created_at`, `expires_at`), trigger immediate key rotation (generates new RS256 or ES256 keypair, marks old key `retiring` for grace period, purges expired keys).
- **User Directory:** Search users, view status, suspend/unsuspend accounts (immediately invalidating sessions & tokens), promote/demote roles (`user`, `developer`, `admin`), verify emails manually.
- **Client Governance:** View all registered apps across all developers, toggle `is_trusted_first_party` (skip consent), toggle `is_verified`, suspend abusive clients.
- **System Audit Log:** Searchable, paginated immutable security log across all users and clients.
- **Built-in Email Outbox Viewer:** Inspect verification/reset emails generated in zero-SMTP mode so operators can test and run completely offline without external email services.
- **Cluster & Rate-Limit Status:** Live view of DB driver, Cache driver, instance ID, active sessions, signing keys, and system settings.

---

## 4. Non-Functional Requirements (NFRs)

### 4.1 Security & Edge-Case Mitigations
| Threat / Edge Case | Mandatory Mitigation |
| :--- | :--- |
| **Authorization Code Interception** | Mandatory PKCE (`S256`) for public clients; PAR support; 60s code TTL |
| **Authorization Code Replay** | Atomic single-use consumption (`UPDATE ... WHERE used_at IS NULL`); replay revokes all tokens from that grant |
| **Refresh Token Theft** | Mandatory Refresh Token Rotation with family lineage; reuse of any rotated token revokes entire family |
| **Open Redirect / URI Manipulation** | Strict exact-match `redirect_uri` validation; reject wildcards, `..`, fragments, non-HTTP(S) schemes; never redirect on invalid `client_id` or `redirect_uri` |
| **Algorithm Confusion / `alg: none`** | Explicit algorithm allowlist (`RS256`, `ES256`) on JWT verification; asymmetric keys only for ID tokens |
| **Private Key Exposure** | Private JWKs encrypted at rest in DB using AES-256-GCM with HKDF-derived master key; never serialized to API/logs |
| **Brute Force & Credential Stuffing** | Multi-tier sliding-window rate limits (IP + identifier), exponential account lockout after 5 failed attempts, constant-time dummy scrypt on non-existent users |
| **User Enumeration** | Identical generic login error (`Invalid credentials`) and identical password-reset acknowledgment regardless of whether email exists |
| **CSRF (Login, Consent, Logout, API)** | Session-bound cryptographic CSRF token + `SameSite=Lax` + `Origin` verification |
| **Clickjacking** | `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'` on auth/consent pages |
| **Session Fixation** | Regenerate session token/ID immediately upon login and MFA completion |
| **Token Leakage in Logs / Referer** | Pino automatic redaction of passwords, secrets, tokens, auth headers; `Referrer-Policy: no-referrer`; `Cache-Control: no-store` on auth/token endpoints |
| **Cross-Client Token Introspection** | Introspection verifies caller owns the token's `client_id` or `aud` |
| **Pairwise Sub Privacy** | Optional pairwise `sub = HMAC-SHA256(sector_secret, user_id + sector_identifier)` per client |
| **Clock Skew** | Configurable leeway (±30s JWT, ±1 step TOTP) |
| **Suspended User / Client** | Active suspension checked at authorize, token, refresh, and userinfo endpoints |

### 4.2 Performance & Responsiveness
- **Discovery & JWKS endpoints:** `< 5 ms` p95 response time (in-memory cached with invalidation on key rotation).
- **Token verification / UserInfo:** `< 15 ms` p95 response time.
- **Token issuance (RS256/ES256 sign):** `< 25 ms` p95 response time.
- **UI Responsiveness:** First Contentful Paint `< 1.0 s`, fully responsive layout supporting 360px mobile viewports through 4K desktop displays, keyboard-accessible forms, light/dark mode support.

### 4.3 Rate Limiting & Abuse Protection
Dual-backend (In-Memory sliding window for single-node; Redis atomic Lua script for multi-node HA) returning standard `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, and `Retry-After` headers:
- **Global API:** 120 requests / min / IP
- **Login / MFA:** 10 requests / 15 min / IP AND 5 failed attempts / 15 min / account (triggers temporary lockout)
- **Registration / Password Reset:** 5 requests / hour / IP
- **Token Endpoint:** 60 requests / min / `(client_id, IP)`
- **Discovery & JWKS:** 300 requests / min / IP
- **Edge Layer (Nginx):** `limit_req_zone` burst shaping + connection limits per IP + request body size cap (`1MB`).

### 4.4 Load Balancing & High Availability
- **100% Stateless App Replicas:** Verified by running 2+ replicas behind Nginx `least_conn` upstream in Docker Compose.
- **Health Probes:**
  - `GET /healthz`: Liveness check (process alive).
  - `GET /readyz`: Readiness check (verifies DB connectivity, Redis connectivity if enabled, and valid active JWKS signing key).
- **Graceful Shutdown:** Handles `SIGTERM` / `SIGINT` by stopping new connections, draining active requests, and closing DB/Redis pools cleanly.
- **Proxy Awareness:** Supports `TRUST_PROXY=true` to accurately extract client IP (`X-Forwarded-For`) and HTTPS scheme (`X-Forwarded-Proto`) behind Nginx, Caddy, Cloudflare, or AWS ALB.

---

## 5. Data Model (Core Schema)

All tables are maintained identically across SQLite (dev/single-node) and PostgreSQL (production HA):

1. **`users`**: `id` (UUID), `email` (unique, normalized lowercase), `username` (unique, nullable), `password_hash`, `name`, `given_name`, `family_name`, `picture`, `phone_number`, `address_json`, `email_verified`, `phone_verified`, `role` (`user`|`developer`|`admin`), `status` (`active`|`suspended`), `totp_secret_enc`, `totp_enabled`, `failed_login_attempts`, `locked_until`, `created_at`, `updated_at`.
2. **`user_recovery_codes`**: `id`, `user_id`, `code_hash`, `used_at`, `created_at`.
3. **`sessions`**: `id`, `browser_session_id` (groups multi-account chooser sessions), `user_id`, `token_hash`, `auth_time`, `amr_json` (`["pwd"]` or `["pwd","otp"]`), `ip_address`, `user_agent`, `expires_at`, `revoked_at`, `last_active_at`, `created_at`.
4. **`oauth_clients`**: `id`, `client_id` (unique `nsid_cli_...`), `owner_user_id`, `name`, `description`, `client_type` (`web`|`spa`|`native`|`m2m`|`device`), `logo_url`, `homepage_url`, `privacy_url`, `tos_url`, `redirect_uris_json`, `post_logout_redirect_uris_json`, `grant_types_json`, `allowed_scopes_json`, `subject_type` (`public`|`pairwise`), `require_pkce`, `is_trusted_first_party`, `is_verified`, `status` (`active`|`suspended`), `access_token_ttl`, `id_token_ttl`, `refresh_token_ttl`, `created_at`, `updated_at`.
5. **`client_secrets`**: `id`, `client_id`, `label`, `secret_prefix`, `secret_hash`, `status` (`active`|`revoked`), `last_used_at`, `created_at`, `revoked_at` *(enables zero-downtime dual-secret rotation)*.
6. **`authorization_codes`**: `code_hash` (PK), `grant_id`, `client_id`, `user_id`, `redirect_uri`, `scope`, `code_challenge`, `code_challenge_method`, `nonce`, `auth_time`, `amr_json`, `expires_at`, `used_at`, `created_at`.
7. **`par_requests`**: `request_uri` (PK), `client_id`, `params_json`, `expires_at`, `used_at`, `created_at`.
8. **`device_codes`**: `device_code_hash` (PK), `user_code` (unique), `client_id`, `scope`, `user_id`, `status` (`pending`|`approved`|`denied`|`consumed`), `interval_sec`, `last_polled_at`, `expires_at`, `created_at`.
9. **`refresh_tokens`**: `id`, `token_hash` (unique), `family_id`, `grant_id`, `client_id`, `user_id`, `scope`, `auth_time`, `amr_json`, `status` (`active`|`rotated`|`revoked`), `replaced_by_id`, `expires_at`, `created_at`.
10. **`revoked_access_tokens`**: `jti` (PK), `grant_id`, `user_id`, `client_id`, `expires_at`, `revoked_at`.
11. **`user_consents`**: `id`, `user_id`, `client_id`, `scopes_json`, `created_at`, `updated_at` (unique `(user_id, client_id)`).
12. **`signing_keys`**: `kid` (PK), `alg` (`RS256`|`ES256`), `public_jwk_json`, `private_jwk_enc`, `status` (`active`|`retiring`|`revoked`), `created_at`, `retires_at`, `expires_at`.
13. **`verification_tokens`**: `token_hash` (PK), `user_id`, `purpose` (`email_verify`|`password_reset`), `expires_at`, `used_at`, `created_at`.
14. **`audit_logs`**: `id`, `event_type`, `severity` (`info`|`warn`|`critical`), `actor_user_id`, `client_id`, `ip_address`, `user_agent`, `metadata_json`, `created_at`.
15. **`email_outbox`**: `id`, `to_email`, `subject`, `body_text`, `body_html`, `status` (`stored`|`sent`|`failed`), `error_message`, `created_at`.

---

## 6. Deployment & Operations Requirements

### 6.1 Local / Free Single-Node Mode
- Requirements: Node.js 24+ only. Zero external databases, zero paid APIs.
- Auto-generates cryptographic `MASTER_ENCRYPTION_KEY` (if dev) and initial RS256 JWKS keypair on first boot.
- Auto-seeds an initial Admin account (configurable via env) and pre-registers the bundled Demo Client App so end-to-end OIDC flows can be tested immediately.

### 6.2 Production Multi-Node HA Mode (Docker Compose)
- `docker compose up --build` launches:
  - `nginx`: Load balancer (`least_conn`, health checks, edge rate limiting, security headers, TLS-ready config).
  - `oidc-1` & `oidc-2`: Two stateless NSID OIDC provider replicas.
  - `postgres`: PostgreSQL 16 with persistent volume & healthcheck.
  - `redis`: Redis 7 with AOF persistence for distributed rate limits & replay protection.
  - `demo-app`: Optional sample Relying Party verifying live end-to-end OIDC integration through the load balancer.

---

## 7. Verification & Acceptance Criteria
The implementation will be accepted only when:
1. **OIDC Spec Compliance Tests Pass:** Automated Vitest suite validates Discovery, JWKS, Auth Code + PKCE (S256), Auth Code Replay Revocation, Refresh Token Rotation + Reuse Family Revocation, `prompt=none/login/consent/select_account`, `max_age`, `nonce`, `at_hash`, PAR, Client Credentials, Device Code Flow, UserInfo scope filtering, Introspection cross-client isolation, Revocation, and RP-Initiated Logout.
2. **Security & Edge-Case Tests Pass:** Automated tests confirm open-redirect blocking, invalid PKCE rejection, rate-limit 429 enforcement, brute-force account lockout, TOTP 2FA & recovery codes, dual client secret rotation, and encrypted key rotation without breaking active tokens.
3. **Live End-to-End Demo Verification:** Signing into the bundled Demo App ("Sign in with NSID") completes the full browser redirect -> login -> consent -> callback -> token exchange -> JWKS ID token verification -> UserInfo display -> token refresh -> logout flow.
4. **Production Build & Docker Config Validated:** TypeScript compiles cleanly with zero errors, frontend production bundle builds cleanly, and multi-node Nginx + Postgres + Redis Docker Compose topology is validated.
