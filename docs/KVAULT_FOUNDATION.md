# K·VAULT foundation — Phase 1

## Architectural decisions

- KINETIK Browser remains independent and works offline without KINETIK ID or K·VAULT; no browser files or installation artifacts are changed in this milestone.
- Reuse the existing storage repository, but isolate the new storage core from the legacy prototype. Do not inherit its wallet-key collection, unauthenticated file routes, or mock-success fallbacks.
- Encrypt payloads on the client before any future transfer. The object service only stores opaque ciphertext; the admin console may manage accounts, quotas, service health and audited operations but does not receive unrestricted decryption keys.
- No automatic upload of browser data, private history, cookies, passwords, session tokens or secrets. Future backup requires explicit opt-in, category allowlists, export/delete, and recovery design.
- No cryptocurrency, paid service, storage provider or real user data is needed for the core MVP.

## First milestone — implemented

Local, dependency-free authenticated encryption and opaque object storage with account namespaces, versioned binary envelopes, bounded object sizes, immutable publication without clobbering, explicit read/delete errors and local regression tests. The test suite is not a full security audit or an integration test.

## Remaining release gates

1. Secure remote API: identity, session-derived tenant authorization, rate limits, quotas, audit trails and test coverage for cross-account access. Add persistent manifests and transactional metadata.
2. Durable client key lifecycle: secure device storage, enrollment/recovery, rotation, revocation and threat-model review. Never send wallet private keys or raw encryption keys to a server.
3. Streaming/chunked encrypted objects and resumable transfers, object-storage adapter, integrity verification and disaster recovery. Enforce quotas independently of the client.
4. Drive UI and owner-only console with strong MFA and restricted metadata access. Separate demo from production; zero fake successful storage responses.
5. KINETIK integration only after security and reliability gates, with explicit opt-in and measured disabled-mode startup/RAM/CPU/network baselines. No storage worker or network activity when disabled.
6. Independently audited test deployment, documentation, privacy policy and operational review before beta use.

## Legacy remediation (not completed)

The legacy public repository includes tracked logs and an uploaded PDF. Ignore rules prevent future accidental additions but do not remove tracked files or their history. Owner must review whether these contain sensitive data and authorize a coordinated cleanup if needed. Do not open, copy, deploy or further expose these files. Existing backend startup, contract ABI mismatches, demo fallbacks, unsafe private-key collection and authentication weaknesses are not resolved by this isolated package. The legacy server must not be deployed to production.

## Second milestone — authorization boundary implemented

The dependency-free local core now includes a development-only session registry and session-scoped object storage facade. Tokens are random, short-lived, digest-indexed, capacity-limited and revocable. File operations derive identity from the authenticated session, not from request account IDs. The regression suite covers missing credentials, expiry, revocation, capacity, same-object-ID isolation and denial before the storage adapter is invoked.

This is an internal adapter, **not** KINETIK ID registration or production identity verification. Keep token issuance internal and only call after verified identity. No HTTP route, admin bypass, production identity provider, network transport, persistent account system or key recovery exists yet. Do not accept real customer data.

Next: select a standards-based identity provider, implement verified sign-in and session delivery with a test-only environment, and design persistent account/role/device records. Add an independently secured admin boundary restricted to operational metadata.

## Third milestone — KINETIK ID development implementation

See [KINETIK_ID.md](KINETIK_ID.md) for the full architecture, threat model, API and operational gates. This milestone adds a dependency-free, development-only identity service under `kvault/src/kinetik-id/` and a loopback HTTP API. It implements verified registration, OAuth 2.0 Authorization Code + PKCE / OpenID Connect RS256 ID-token verification with a local development issuer, scrypt password verification, TOTP MFA (RFC 6238), single-use recovery codes, device-bound sessions, account recovery, hash-chained audit logging, and a separately authenticated administrator control plane with mandatory MFA and deny-by-default RBAC.

Every storage operation derives tenant ownership from the verified user session; owner/accountId request parameters are rejected, admin sessions cannot authenticate storage, and the automated suite passes including unauthorized and cross-account regression tests over HTTP. Production composition is explicitly refused: external OIDC provider, secure verification delivery, persistent/distributed sessions, client key escrow, rate-limit hardening and independent security review remain required. KINETIK Browser and the legacy `server/` package are untouched.

## Fourth milestone — K·VAULT Drive development implementation

See [KVAULT_DRIVE.md](KVAULT_DRIVE.md) for the full architecture, API, test coverage and production gates. `StorageGateway` now independently verifies live user sessions on every operation and derives quotas from authoritative stored bytes with ledger reconciliation and failure recovery. `src/drive/` adds user-key-controlled envelope encryption, encrypted manifests, recovery/passphrase key slots, folders, versioned files, favorites, trash/restore, quotas and admin quota controls. `kvault/drive-ui/` is a development-only React TypeScript dashboard with WebCrypto envelope interoperability, grid/list views and upload progress. All 57 tests in `kvault` pass, plus dashboard typecheck/build in CI. No production deployment, KINETIK Browser changes or legacy `server/` changes.

## Fifth milestone — KINETIK CONTROL development implementation

See [KVAULT_CONTROL.md](KVAULT_CONTROL.md) for the full architecture, API, crash-recovery design, `sessionStorage` key-custody risk review, tests and production gates. `src/kinetik-id/control.js` adds a permission-scoped control plane backed exclusively by real operational metadata; `/control` serves the separate dark Obsidian React TypeScript console in `kvault/admin-ui/`. Mandatory administrator MFA, deny-by-default role-scoped permissions in `/v1/admin/me`, separate admin cookie sessions with CSRF, typed-phrase confirmation for destructive actions, hash-chained audit logging and authoritative local crash/accounting reconciliation are enforced. All 65 tests in `kvault` pass, plus both dashboard typechecks/builds in CI. No production deployment, KINETIK Browser changes or legacy `server/` changes.
