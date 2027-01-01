# KINETIK ID — development implementation

Status: **development environment only**. This milestone implements a working, standards-based identity layer inside the isolated, dependency-free `kvault/` package. It is not a production identity provider or hosted service. Production composition is explicitly refused by `createKinetikId({ environment: 'production' })`.

KINETIK Browser, the legacy `server/` package (including its JWT fallback secret, `skipAuth`, and wallet private-key routes), and the Draft PR #1 merge state are untouched.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│ Development HTTP API (loopback only) — kvault/src/kinetik-id/       │
│   /v1/auth/*   user registration, verification, sessions, devices,  │
│                TOTP MFA, account recovery                           │
│   /v1/oidc/*   local OIDC issuer (discovery, JWKS, code+PKCE, JWT)  │
│   /v1/objects/:id  storage data plane (session-derived ownership)   │
│   /v1/admin/*  separate admin control plane (metadata only)         │
│   /v1/dev/outbox   loopback-only verification message inspection    │
└──────────────────────────────┬──────────────────────────────────────┘
                               │
   User sessions (device-bound)      Admin sessions (15 min, MFA)
   SessionRegistry (user realm)      SessionRegistry (admin realm)
   AccountRegistry / DevOutbox       AdminRegistry (separate store)
   DeviceRegistry / ChallengeService
                               │
                        StorageGateway
          ownership = ctx.accountId from verified user session only
                               │
              LocalObjectStore (AES-256-GCM envelope)
```

Composition root: `kvault/src/kinetik-id/index.js` (`createKinetikId`). HTTP assembly: `kvault/src/kinetik-id/http-server.js` (`createKinetikIdServer`).

## Standards and primitives

| Concern | Implementation |
| --- | --- |
| Password hashing | scrypt (RFC 7914), N=16384, r=8, p=1, 32-byte salt, 64-byte derived key; per-hash constant-time comparison; dummy verification for unknown accounts |
| Verification challenges | 16-character opaque codes stored as SHA-256 digests, 10-minute TTL, 5-attempt cap, single use, attempt counts persisted atomically |
| Federation / SSO | OAuth 2.0 Authorization Code + PKCE S256 (RFC 7636), OIDC Core ID token validation (issuer, audience, signature via JWKS, `exp`, `iat`, `nonce`, `auth_time`), single-use 60-second codes |
| Signing | RS256 JWS with RSA public key reconstructed from JWK modulus/exponent; strict header and algorithm checks (no `alg: none`, no HS256 confusion) |
| Sessions | 256-bit opaque random tokens; only SHA-256 digests persisted in `SessionRegistry`; 15-minute TTL; user sessions bound to active device ID; rotation, per-token, per-device and per-account revocation |
| MFA | TOTP (RFC 6238; HMAC-SHA1, 30-second period, 6 digits) with ±1 step window and constant-time comparison; 8 single-use 80-bit recovery codes stored as digests |
| Audit | Append-only NDJSON with SHA-256 hash chaining; excludes passwords, tokens, encryption keys and challenge codes |
| Storage | `kvault/src/envelope.js` AES-256-GCM with AAD binding `{accountId, objectId}` and `LocalObjectStore` per-account namespaces |

`DevOidcIssuer` (`kvault/src/kinetik-id/dev-issuer.js`) is a **development-only** local OIDC issuer. It issues real RS256-signed ID tokens, enforces PKCE S256, exact redirect URI allowlists, state/nonce binding, and single-use authorization codes. Production must use an independently operated, conforming OIDC provider.

## Identity lifecycle

1. **Registration** (`POST /v1/auth/register`): validates email/password strength, stores scrypt hash, creates a single-use email verification challenge delivered to `DevOutbox` (development). The account remains `pending_verification` and cannot log in.
2. **Verification** (`POST /v1/auth/verify-email`): consumes the challenge and activates the account.
3. **Login** (`POST /v1/auth/login`): constant-time password verification (with lockout after 5 failures for 15 minutes), TOTP/recovery-code check when MFA is enabled, device registration, and issuance of a device-bound user session.
4. **MFA** (`/v1/auth/mfa/enroll`, `/confirm`, `/disable`): generates an `otpauth://` TOTP secret, confirms a valid code before enabling MFA, and issues single-use recovery codes.
5. **Devices** (`GET /v1/auth/devices`, `DELETE /v1/auth/devices/:deviceId`): lists active/revoked devices; revoking a device also revokes every session bound to it.
6. **Account recovery** (`/v1/auth/recovery/start`, `/complete`): single-use emailed challenge resets password, disables MFA, revokes all devices and all user sessions.

## Storage ownership invariant

`StorageGateway` (`kvault/src/kinetik-id/gateway.js`) and `/v1/objects/:objectId` derive the tenant **only** from a verified user `AuthContext`:

- `ctx.realm === 'user'` and a `ctx.accountId` validated as a 128-bit hex ID are mandatory.
- `StorageGateway` independently re-verifies every context against the live `SessionRegistry` (token hash, expiry, realm, account, device, CSRF, MFA and active device) on **every** operation; forged, revoked, expired and device-revoked contexts fail even if previously valid.
- Quota is derived from authoritative published envelope bytes via `LocalObjectStore.list(accountId)`; the `usage.json` ledger is reconciled from actual bytes after every mutation and read, so crashes and failed writes cannot leave quota drifted.
- Request parameters named `owner`, `accountId`, or `userId` are rejected with `400`.
- Administrator sessions live in a separate store and registry with `realm: 'admin'`; they fail user authentication (`401`) and are rejected by the gateway with `403`.
- No gateway method accepts an owner or account ID from the caller. Envelopes are stored under the derived account namespace and quota accounting is per derived account.
- Failures propagate honestly: missing objects return `404`, duplicates `409`, quota exceeded `413`, invalid envelopes `400`; no simulated success.

## Administrator boundary

Administrator authentication uses a **separate** `AdminRegistry`, `SessionRegistry`, session cookie (`kinetik_admin` vs. `kinetik_id`), and login route (`/v1/admin/login`). MFA is mandatory: an admin cannot log in until TOTP enrollment has been confirmed; a password alone always returns `MFA_REQUIRED`.

Deny-by-default RBAC (`kvault/src/kinetik-id/rbac.js`):

| Role | Permissions |
| --- | --- |
| `service-viewer` | `service:health:read`, `audit:read` |
| `account-operator` | `accounts:read`, `accounts:disable`, `devices:read`, `service:health:read` |
| `security-admin` | `accounts:read`, `accounts:disable`, `devices:read`, `audit:read`, `admins:read`, `service:health:read` |

A module-load guard refuses any permission matching `object|file|plaintext|ciphertext|decrypt|key|storage|session:issue`. Admin routes expose operational metadata only; no admin route can read objects, ciphertext, plaintext, keys, or issue user sessions.

## HTTP security controls

- `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`.
- Session cookies: `HttpOnly; SameSite=Strict; Path=/` with CSRF token header (`x-kinetik-csrf`) and `Origin` validation on state-changing cookie requests. Bearer mode (`x-kinetik-session: bearer`) is available for non-browser clients.
- Bounded JSON/binary bodies, per-client sliding-window rate limiting, and loopback restriction on `/v1/dev/outbox`.
- `Secure` cookies, `__Host-` prefix and TLS are required for any production deployment; the development composition root binds loopback HTTP and refuses production mode.

## Tests and verification

Run from `kvault/`: `npm test` (Node.js 22+, no dependencies, temporary directories cleaned automatically).

57 tests pass: 24 original foundation tests, 19 KINETIK ID tests, and 14 Phase 3 gateway/Drive/browser-interop tests covering scrypt/RFC 6238 TOTP vectors, verification challenges and lockouts, MFA and single-use recovery codes, device revocation, admin mandatory MFA and RBAC, hash-chained audit tampering, OIDC PKCE/RS256 ID-token verification, session rotation, forged/revoked/expired session contexts, authoritative quota reconciliation and concurrent writes, encrypted manifest/version/trash operations, browser↔Node WebCrypto envelope interoperability, and HTTP regression tests for unauthenticated, cross-account, owner-override, CSRF/Origin, admin data-access, and recovery revocation scenarios.

## Pending before production

- External, conforming OIDC provider and production identity verification with real email delivery (no `DevOutbox`).
- Durable/persistent account, device, session and audit storage with distributed revocation semantics; crash-consistent multi-node writes.
- Client-side key escrow, device enrollment and verifiable key recovery; server still must never hold plaintext or keys.
- TLS termination, `Secure`/`__Host-` cookies, production rate limiting, DDoS/WAF, secret management, backup/DR and observability.
- Independent security review, threat modeling, key rotation, and explicit authorization before any production deployment or public release.
