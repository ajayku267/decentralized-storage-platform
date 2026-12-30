# K·VAULT storage foundation (0.1.0 prototype)

This dependency-free Node.js package is the first milestone toward K·VAULT Drive and optional KINETIK browser backup. It does not import the legacy app, use a blockchain, contact a remote service or modify KINETIK Browser.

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

There is no HTTP server, browser integration, hosted service, administrator console, remote synchronization, IPFS pinning or blockchain deployment in this milestone.

## KINETIK ID integration boundary (prototype)

`SessionRegistry` issues short-lived, opaque, random session tokens **only after a trusted caller has verified identity**. It stores a SHA-256 digest of each token in memory, not the original token. It supports per-session and per-account revocation, expiry, and a bounded session count. A process restart invalidates the sessions.

`AuthorizedObjectStore` derives the account namespace by authenticating the token. Its put/get/remove operations do not accept an account ID from the requester. Invalid or expired credentials fail before touching storage. There is no privileged administrator decryption path. The low-level local adapter is internal and must not be exposed to user-controlled identifiers without authorization.

This is not a working registration, login, password, passkey, OAuth or MFA service. Never expose the trusted issuance method as an HTTP endpoint. In-flight operations authorized before revocation may finish; production must define cancellation and revocation semantics. Real deployment needs an established identity provider, secure browser session delivery, persistent/distributed session handling, rate limits, audit logs, recovery, and explicit cross-tenant tests at the network boundary.
