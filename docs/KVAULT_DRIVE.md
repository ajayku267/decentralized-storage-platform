# K·VAULT Drive — Phase 3 development implementation

K·VAULT Drive adds encrypted file and folder management, uploads/downloads, encrypted metadata, favorites, trash/restore, quota enforcement and file versioning to the isolated `kvault/` core, plus a development-only React TypeScript dashboard in `kvault/drive-ui/`. This is a local prototype: no cloud provider, no deployment, no real user data, and no changes to KINETIK Browser or the legacy `server/` package.

## Architecture and trust boundary

```
Browser (drive-ui)                     Loopback API (src/kinetik-id/http-server.js)
 ├─ KINETIK ID cookie/CSRF session  ─► ├─ authenticateRequest(req, 'user')
 ├─ Master key in browser memory /     ├─ DriveService (src/drive/service.js)
 │  tab-scoped sessionStorage only     │   ├─ verifies live user session on every call
 ├─ AES-256-GCM KV01 envelopes         │   ├─ per-account object ledger (opaque IDs/kinds only)
 ├─ Encrypted manifest + node fields   │   └─ StorageGateway (src/kinetik-id/gateway.js)
 └─ Recovery/passphrase KEK wrapping   │       ├─ independent live-session verification
                                        │       ├─ authoritative quota from LocalObjectStore.list()
                                        │       └─ Atomic KV01 object files on local filesystem
```

- **Zero knowledge:** file contents, file/folder names, MIME types, favorite flags, trash timestamps and version history live in the encrypted manifest (`src/drive/manifest.js`) or in KV01 envelopes. The server stores only opaque 32-hex object IDs, byte counts, kinds, manifest CAS versions and key-slot descriptors.
- **User-controlled keys:** the browser generates a random 256-bit master key and a separate 52-character base32 recovery key. KEKs derived locally from the recovery key (`SHA-256(prefix || raw32)`) or a passphrase (`PBKDF2-HMAC-SHA256`, 310,000 iterations) wrap the master key into user key slots. The server never receives passwords, master keys, recovery keys, plaintext or metadata.
- **Envelope format:** `KV01 | iv(12) | tag(16) | ciphertext` with AES-256-GCM and AAD `KINETIK/KVAULT/v1:<accountId>:<objectId>`. Browser WebCrypto splits the GCM tag from the ciphertext and binds the exact client-generated object ID before upload. `test/drive-ui-crypto.test.js` proves browser↔Node interoperability for envelopes, key wrapping, passphrase KEKs, encrypted fields and manifests.
- **Independent session verification (Phase 3 hardening):** `StorageGateway` calls `IdentitySessionManager.verifyContext` → `SessionRegistry.verifySessionContext` on every `put`, `replace`, `get`, `remove` and `usage` call. Forged owner/device/expiry/CSRF/MFA fields, revoked or expired tokens, revoked devices and admin contexts are rejected even if a context object was previously valid. `DeviceRegistry.assertActive` is checked for user realms.
- **Authoritative quota and failure recovery:** quota is measured from `LocalObjectStore.list(accountId)` (published `<32-hex>.kv` files only; temp files and symlinks ignored), not from a client counter or mutable ledger. The optional `usage.json` ledger is reconciled from actual bytes after every mutation and on reads, self-healing drifted or partially written state. Per-account mutations are serialized; failed writes, quota rejections and concurrent uploads keep bytes consistent. A separate `drive.json` ledger tracks opaque object ownership, key slots and manifest CAS versions.

## Encrypted Drive operations

| Capability | Implementation |
| --- | --- |
| Folders | Create, navigate with breadcrumbs, rename, favorite, trash/restore cascade, permanent delete |
| Files | Client-side encrypt → upload with progress → manifest CAS update; download/decrypt; rename; favorite |
| Versioning | New version uploads a new immutable encrypted object; version history supports per-version download and deletion |
| Trash | Trash/restore (with parent-in-trash checks), empty trash purges all orphaned versions |
| Quotas | System ceiling + admin-adjustable per-account quota; enforced server-side from authoritative bytes |
| Key lifecycle | Setup generates master + recovery key and two wrapped key slots; unlock via recovery key or passphrase; lock clears tab key cache |
| Views | Responsive grid/list toggle, search over locally decrypted names, favorites, trash, quota meter |

### HTTP API (loopback development only)

- `GET /v1/drive/state`, `GET/PUT /v1/drive/manifest` (`x-kinetik-manifest-version` CAS, binary KV01)
- `GET/POST /v1/drive/key-slots`, `GET/DELETE /v1/drive/key-slots/:slotId`
- `POST /v1/drive/objects` (`x-kinetik-object-id`, `x-kinetik-object-kind`), `GET/DELETE /v1/drive/objects/:objectId`
- `POST /v1/admin/accounts/:accountId/quota` (requires `quotas:manage` admin RBAC, operational metadata only)
- `GET /drive` serves the compiled dashboard from the same origin with strict CSP, no-store, and path-traversal protection.

All `/v1/drive/*` routes reject `owner`, `accountId` and `userId` query parameters, require a verified user session (cookie sessions require CSRF), and re-verify on every service/gateway call. Generic `/v1/drive/objects/*` routes accept only `file_version` objects; wrapped key slots and the control manifest are reachable exclusively through their dedicated routes. `/v1/auth/me` returns the current `csrfToken` for cookie sessions so the dashboard can restore state-changing capability after a page reload. Admin sessions cannot read user objects, manifests or key slots.

## Dashboard development workflow

```sh
cd kvault/drive-ui
npm ci
npm run dev       # Vite dev server (pair with the loopback API on 127.0.0.1)
npm run build     # tsc --noEmit && vite build → dist/
```

The compiled `dist/` can be passed as `dashboardDir` to `createKinetikIdServer(identity, { dashboardDir })`, which serves it at `/drive` on the same origin. CI runs `npm test` in `kvault` and `npm ci && npm run build` in `kvault/drive-ui` on Node 24.

## Tests

65 automated tests pass in `kvault` (`npm test`), including 8 Phase 4 control-plane tests in `test/control-plane.test.js` (see [KVAULT_CONTROL.md](KVAULT_CONTROL.md)) and these Drive test files:

- `test/gateway-session.test.js` — forged/revoked/expired/device-revoked/admin contexts, quota drift reconciliation, failed and concurrent writes.
- `test/drive.test.js` — WebCrypto↔Node envelope interop, master/recovery/passphrase key wrapping, encrypted manifest operations, versions, favorites, trash cascade/restore/purge, DriveService ownership and CAS.
- `test/drive-http.test.js` — HTTP cross-account isolation, owner-parameter rejection, encrypted manifest CAS, cookie CSRF enforcement, admin quota-only access, session revocation, dashboard asset CSP and path traversal.
- `test/drive-ui-crypto.test.js` — direct browser crypto source ↔ Node backend interoperability.

The compiled dashboard was also exercised end-to-end in a real browser against a loopback server using synthetic accounts and files: registration/verification, setup and one-time recovery key display, passphrase and recovery-key unlock, reload auto-unlock with CSRF recovery, folder creation, multi-file encrypted uploads, version upload and history refresh, download/decrypt, favorites, list view, trash/restore/empty-trash, and quota update. Server state files were scanned to confirm no filenames, plaintext, passwords or key material persisted server-side.

## Limitations and production gates

1. **Development-only composition:** `createKinetikId` refuses non-development environments, uses a local development email outbox, loopback HTTP without TLS/`Secure` cookies, in-memory sessions and local filesystem objects.
2. **Key custody and recovery UX (tab `sessionStorage` review):** for development convenience the raw 32-byte master key is cached in tab-scoped `sessionStorage` so page reloads auto-unlock without re-entering a passphrase/recovery key. This is **not production-safe**: any script executing in the same origin (XSS, compromised dependency, injected extension content script) can read the key with `sessionStorage.getItem`, copy it out, and decrypt any object the user can access; `sessionStorage` is not HttpOnly, not device-bound, and readable for the entire lifetime of the tab even after the user session expires or is revoked client-side. A secure production replacement must keep the master key **non-extractable** and outside web-readable storage: wrap/generate it via an OS-protected credential store (platform authenticator/WebAuthn PRF or native keychain-backed enclave), hold only a non-extractable `CryptoKey` handle in memory/IndexedDB bound to origin + device attestation, require explicit re-unlock after reload or idle timeout, and clear the handle on lock/logout, session revocation and tab close. Device enrollment/rotation/revocation and the recovery ceremony must be audited; recovery keys and passphrases remain client-side only, so losing both is unrecoverable by design. See [KVAULT_CONTROL.md](KVAULT_CONTROL.md) for the control-plane risk review.
3. **Object size and streaming:** envelopes are buffered up to 8 MiB plaintext; no chunked/resumable uploads, deduplication, object-storage adapter, backups or disaster recovery.
4. **Quota durability:** authoritative byte listing self-heals the local ledger, but production needs distributed atomic quota accounting across concurrent API instances and storage backends.
5. **Browser hardening:** production CSP, key storage, XSS supply-chain review, independent cryptography/security audit and penetration testing are required before beta.
6. **KINETIK integration:** no automatic browser backup or worker; KINETIK Browser remains untouched. Integration requires explicit opt-in, category allowlists and measured disabled-mode baselines.
