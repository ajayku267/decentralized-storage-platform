# K·VAULT storage foundation + KINETIK ID (development)

This dependency-free Node.js package implements the K·VAULT cryptographic storage foundation and the development implementation of KINETIK ID. It does not import the legacy app, use a blockchain, contact a remote service or modify KINETIK Browser.

## Run tests

From the repository root, use Node.js 22 or later:

```sh
cd kvault
npm test
```

No npm install, environment variables, wallet, database, or API key is required. Tests use synthetic bytes and temporary directories removed after each test.

## API and trust boundary

- `generateKey()`: returns an in-memory random 256-bit encryption key.
- `newId()`: generates an opaque random identifier.
- `seal(bytes, key, {accountId, objectId})`: AES-256-GCM encryption with a fresh random nonce; authenticated additional data binds each envelope to its account and object identifiers.
- `unseal(bytes, key, scope)`: authenticates ciphertext before returning plaintext; tampering, incorrect key or wrong scope fails.
- `LocalObjectStore`: a local, ciphertext-envelope storage adapter with account namespaces, safe path identifiers, no-overwrite writes, bounded reads and explicit failure propagation.

The storage adapter checks envelope format, not its cryptographic authenticity (it does not possess the key). Callers must authenticate and decrypt downloaded data independently. Account namespaces are **not authentication**; the future API must determine the account from a validated session, never from caller-controlled body/query fields. Use only a trusted, OS-protected filesystem directory. Local-adversary/symlink attacks, filesystem crash consistency, quotas and durable key recovery are not solved here.

Prototype object limit: 8 MiB plaintext. Each operation buffers an object; streaming and resumable transfers require a later chunked, authenticated format. The key is caller-owned; this package neither persists it nor solves device enrollment or recovery. Do not use with real customer data or production backups.

The foundation package has no browser integration, hosted service, remote synchronization, IPFS pinning or blockchain deployment. A loopback-only development HTTP server and metadata-only administrator control plane were added under `src/kinetik-id/` (see below); no production service is deployed.

## KINETIK ID integration boundary (prototype)

`SessionRegistry` issues short-lived, opaque, random session tokens **only after a trusted caller has verified identity**. It stores a SHA-256 digest of each token in memory, not the original token. It supports per-session and per-account revocation, expiry, and a bounded session count. A process restart invalidates the sessions.

`AuthorizedObjectStore` derives the account namespace by authenticating the token. Its put/get/remove operations do not accept an account ID from the requester. Invalid or expired credentials fail before touching storage. There is no privileged administrator decryption path. The low-level local adapter is internal and must not be exposed to user-controlled identifiers without authorization.

This is not a production registration, login, passkey, OAuth or MFA service. Never expose the trusted issuance method as an HTTP endpoint. In-flight operations authorized before revocation may finish; production must define cancellation and revocation semantics.

## KINETIK ID (development only)

`kvault/src/kinetik-id/` adds a working, dependency-free identity layer and a loopback HTTP API with real verification challenges, scrypt passwords, TOTP MFA, single-use recovery codes, device-bound sessions, OIDC Authorization Code + PKCE S256 with RS256 ID token verification via a local development issuer, hash-chained audit logging, and a separately authenticated admin control plane with mandatory MFA and deny-by-default metadata-only RBAC.

`StorageGateway` derives tenant ownership strictly from a verified user session; `owner`/`accountId`/`userId` request parameters are rejected, and admin sessions cannot access storage. `createKinetikId` refuses any environment other than `development`.

See [docs/KINETIK_ID.md](../docs/KINETIK_ID.md) for the architecture, routes, threat model and remaining production gates. The 57-test suite (`npm test`) includes unauthorized and cross-account HTTP regression tests. Do not use with real customer data or deploy as a production service.

## K·VAULT Drive (development only)

`src/drive/` adds user-controlled key slots (recovery key / passphrase KEK wrapping), encrypted manifests, folders, versioned file uploads/downloads, favorites, trash/restore and authoritative quota enforcement. `StorageGateway` re-verifies the live user session on every operation and reconciles usage from `LocalObjectStore.list()`. `drive-ui/` is a React TypeScript Vite dashboard with WebCrypto AES-GCM envelope interoperability, grid/list views, upload progress, version history and key setup/recovery (`cd drive-ui && npm ci && npm run build`).

See [docs/KVAULT_DRIVE.md](../docs/KVAULT_DRIVE.md) for architecture, routes, limitations and production gates.

## KINETIK CONTROL (development only)

`src/kinetik-id/control.js` provides a permission-scoped administrative control plane over real operational metadata (accounts, administrators, devices, sessions, authoritative storage analytics, service health and searchable hash-chained audit events) with local crash/accounting reconciliation. `admin-ui/` is a separate dark Obsidian React TypeScript console served at `/control` with mandatory administrator MFA, deny-by-default role-gated navigation, separate CSRF-protected cookie sessions and typed-phrase confirmations for destructive operations. Administrators never receive user plaintext, master/recovery keys, key slots, passwords or tokens.

See [docs/KVAULT_CONTROL.md](../docs/KVAULT_CONTROL.md) for architecture, routes, the tab-`sessionStorage` key-custody risk review, tests and production gates. `npm test` runs 65 regression tests; `cd admin-ui && npm ci && npm run build` typechecks and builds the console.
