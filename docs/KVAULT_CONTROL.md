# KINETIK CONTROL — Phase 4 development administrator console

KINETIK CONTROL is a **separate, independently operated, development-only administrator console** for the isolated `kvault/` core. It exposes real operational data from KINETIK ID and K·VAULT Drive through a permission-scoped control plane and a React TypeScript dashboard at `kvault/admin-ui/`. It does not deploy, publish, merge Draft PR #1, or modify KINETIK Browser or the legacy `server/` package.

## Architecture and trust boundary

```
Browser (admin-ui)                    Loopback API (src/kinetik-id/http-server.js)
 ├─ Separate admin cookie session  ─► ├─ authenticateRequest(req, 'admin')
 │  (kinetik_admin, HttpOnly,        │   ├─ mandatory MFA (ctx.mfa === true)
 │   SameSite=Strict) + CSRF header  │   ├─ deny-by-default RBAC (ADMIN_ROLES)
 ├─ No tokens in browser storage    │   └─ ControlPlane (src/kinetik-id/control.js)
 └─ Dark Obsidian UI, 8 sections     │       ├─ accounts / admins / devices / sessions
                                     │       ├─ audit.read() + verify() hash chain
                                     │       └─ DriveService.inspectAccount() + Gateway
                                     │           └─ authoritative .kv listing & crash recovery
```

- **Real data only:** every metric, table and detail panel is derived from `AccountRegistry`, `AdminRegistry`, `DeviceRegistry`, `SessionRegistry.listActive()`, `AuditLog`, `DriveService` metadata and `LocalObjectStore.list()`. There are no fabricated counters, mock successes or random sample values in the console or API.
- **Operational scope only:** administrators may manage account status, per-account quota ceilings, devices, user/admin session revocation, local consistency reconciliation and view sanitized audit/health metadata. No administrative role can read, decrypt, issue storage sessions for, or export user plaintext, master keys, recovery keys, key slots, passwords, envelopes, tokens or CSRF secrets. `rbac.js` fails closed if any permission matches `/object|file|plaintext|ciphertext|decrypt|key|storage|session:issue/i`.
- **Realm isolation:** user sessions (`kinetik_id`) and admin sessions (`kinetik_admin`) live in separate `SessionRegistry` instances with distinct realm metadata. `IdentitySessionManager.verifyContext()` and `SessionRegistry.verifySessionContext()` re-verify live sessions on every storage/Drive operation; admin tokens are rejected by the data plane and user tokens are rejected by `/v1/admin/*`.
- **Cookie-session CSRF:** state-changing cookie requests require `x-kinetik-csrf` matching the session's CSRF token plus a same-origin `Origin` check. `/v1/admin/me` returns the current CSRF token and **only the signed-in administrator's role-scoped permissions** so the UI can gate sections correctly after reloads and role changes.
- **Immutable audit:** mutations and denied authorization attempts append to the hash-chained audit log (`audit.ndjson`). `AuditLog.cleanDetail()` rejects secret-like detail keys. Admin listing endpoints expose no tokens, hashes or CSRF values.

## Console sections (`/control`)

1. **Ecosystem Overview** — live totals (accounts, verification/MFA, administrators, devices, active user/admin sessions, published objects/bytes, audit chain), service status, signed-in administrator session, and optional consistency reconciliation.
2. **User Management** — searchable/filterable sanitized account metadata with quota usage, device/session counts, detail panel (opaque object kinds, manifest version, key-slot count), enable/disable and session revocation behind typed-phrase confirmations.
3. **Storage Analytics & Quotas** — authoritative published-byte usage, object-kind distribution, manifest/key-slot counts, per-account quota allocation and reconciliation.
4. **Devices & Sessions** — device inventory with active session counts, device revocation (tears down bound user sessions), realm-filterable session inventory (metadata only), and global user-session revocation.
5. **Security Center** — mandatory MFA posture, admin roster, role permission matrix, recent admin actions and denied events.
6. **Service Health** — real API status, environment, audit-chain verification, effective runtime limits and enforced controls.
7. **Audit Logs** — searchable, action- and realm-filterable hash-chained events with chain validity status.
8. **Administration Settings** — read-only effective security policy, limits, roles/permissions and development notes.

All destructive operations require a modal confirmation with a typed phrase (`DISABLE`, `ENABLE`, `REVOKE`, `REVOKE ALL`, `UPDATE`, `RECONCILE`). Compiled assets are served same-origin under `/control` with strict CSP (`default-src 'self'`, no remote assets), `no-store`, `nosniff`, `X-Frame-Options: DENY`, and path-traversal protection.

## HTTP API (loopback development only)

| Method & path | Required permission |
| --- | --- |
| `POST /v1/admin/login`, `POST /v1/admin/logout`, `GET /v1/admin/me` | valid admin session + mandatory MFA |
| `GET /v1/admin/overview`, `/v1/admin/health`, `/v1/admin/settings` | `service:health:read` |
| `GET /v1/admin/accounts`, `/v1/admin/accounts/:id` | `accounts:read` |
| `POST /v1/admin/accounts/:id/disable`, `/enable` | `accounts:disable`, `accounts:enable` |
| `POST /v1/admin/accounts/:id/quota` | `quotas:manage` |
| `GET /v1/admin/storage`, `POST /v1/admin/maintenance/reconcile` | `quotas:manage` |
| `GET /v1/admin/devices`, `/v1/admin/accounts/:id/devices`, `/v1/admin/devices/:id` | `devices:read` |
| `POST /v1/admin/accounts/:id/devices/:deviceId/revoke` | `devices:revoke` |
| `GET /v1/admin/sessions` | `sessions:read` |
| `POST /v1/admin/accounts/:id/sessions/revoke`, `/v1/admin/sessions/revoke-user-all` | `sessions:revoke` |
| `GET /v1/admin/security`, `/v1/admin/admins` | `admins:read` |
| `GET /v1/admin/audit` | `audit:read` |

Roles (deny by default): `service-viewer` = health + audit; `account-operator` = account/device/session/quota operations + health; `security-admin` = all operational permissions including admin roster and audit. Invalid IDs, filters, limits, quotas, cross-account device pairings and unknown paths fail closed with 400/403/404.

## Local crash recovery and accounting consistency

- `LocalObjectStore.list()` remains authoritative: only published `<32-hex>.kv` regular files are counted. `cleanupStaleTemps(accountId)` removes only abandoned `.<32-hex>.tmp` write files older than 5 minutes, never published objects or in-flight writes. `listAccountIds()` discovers account namespaces on disk.
- `StorageGateway.inspectAccount(accountId)` (admin control-plane only, no ciphertext access) measures authoritative bytes, reconciles the optional `usage.json` cache, and reports stale temp cleanups. Per-account approved quotas are enforced by `StorageGateway` through a validated quota provider clamped to the system ceiling, so generic object routes and Drive routes share one quota boundary.
- `StorageGateway.reconcileUsage()` and `DriveService.reconcileMetadata(accountIds)` rebuild cached accounting and Drive control metadata from published objects, repair drifted or orphaned ledger entries, remove stale temps, and audit repairs when any occur. Reconciliation is serialized per account and across recovery passes.

## Tab `sessionStorage` master-key risk review

`drive-ui` caches the raw 32-byte Drive master key in tab-scoped `sessionStorage` to allow reload auto-unlock without re-entering credentials. **This is a development shortcut, not a production key store.** Any same-origin script (XSS, compromised dependency or extension content script) can read `sessionStorage` and exfiltrate the key; it is not HttpOnly, not device-bound, and persists for the tab's lifetime independently of server-side session revocation.

Secure production replacement: keep the master key **non-extractable** outside web-readable storage — generate/wrap via an OS-protected credential store (WebAuthn/platform authenticator PRF or native keychain-backed enclave), hold only a non-extractable `CryptoKey` handle in memory or origin+device-bound IndexedDB, require explicit re-unlock after reload/idle timeout, and clear the handle on lock, logout, session revocation and tab close. Pair this with audited device enrollment/rotation/revocation and a reviewed recovery ceremony. Recovery keys and passphrases remain client-side only; losing both is unrecoverable by design. The admin console never stores keys or tokens in browser storage (`localStorage`/`sessionStorage` absent from `admin-ui/src`).

## Development workflow

```sh
cd kvault
npm test                     # 65 automated tests
cd drive-ui && npm ci && npm run build
cd ../admin-ui && npm ci && npm run build
```

Pass the compiled directories to `createKinetikIdServer(identity, { dashboardDir, adminDashboardDir })` to serve `/drive` and `/control` from the same loopback origin. CI (`.github/workflows/kvault-core.yml`) runs the test suite and both dashboard typecheck/builds on Node 24.

## Tests and real-browser smoke test

`test/control-plane.test.js` adds 8 API/UI regression tests (65 total, all passing), covering:

- real operational totals, storage analytics, settings and secret absence in API responses and state files;
- deny-by-default RBAC propagation to `/v1/admin/me`, privilege escalation denials and audited denials;
- user/admin realm isolation, admin denial on user storage/Drive routes and user denial on admin routes;
- admin cookie-session CSRF and same-Origin enforcement;
- destructive operations (quota enforcement, device/session revocation, disable/enable), searchable audit;
- strict input validation for IDs, quotas, limits, realms and filters;
- local crash/reconciliation recovery (stale temp removal, drifted usage cache and orphaned metadata);
- `/control` asset CSP, traversal protection and admin-ui source guards.

A real-browser Brave smoke test against a loopback server with synthetic accounts, one encrypted object and three administrator roles verified: mandatory MFA login (invalid TOTP rejected, valid TOTP accepted), all eight console sections rendering live data, audit search/realm filter, device and session inventories, account detail, confirmation-gated quota update, disable/enable with cascading session/device revocation, consistency reconciliation, and role-gated navigation for `service-viewer` (4 sections; `/v1/admin/accounts` 403, `/v1/admin/overview` 200). No uncaught JS errors or CSP violations occurred; temporary server state and browser tabs were removed. The browser test caught and fixed a role-permission leak in `/v1/admin/me`, now covered by automated regression assertions.

## Limitations and remaining production gates

1. Development-only composition root: loopback HTTP without TLS/`Secure` cookies, local development outbox, in-memory sessions, local filesystem objects; production deployment is intentionally refused.
2. External OIDC provider, durable/distributed session, account, quota and audit storage; OS-protected key custody and audited recovery ceremony (see `sessionStorage` review above).
3. Chunked/resumable and streaming transfers, object-storage adapter, backups and disaster recovery; current envelope limit is 8 MiB plaintext.
4. Production CSP/XSS supply-chain hardening, rate-limit/abuse controls, independent cryptography/security audit and penetration testing before any beta use.
5. KINETIK Browser and the legacy `server/` package remain untouched; no browser integration, deployment, publishing or PR merge.
