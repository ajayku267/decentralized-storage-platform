import { createHash, randomBytes } from 'node:crypto';
import { validateId } from './identity.js';

const TOKEN = /^[a-f0-9]{64}$/;
const DEFAULT_TTL_MS = 15 * 60 * 1000;
const MAX_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_SESSIONS = 10_000;
const METADATA_KEYS = new Set(['realm', 'deviceId', 'mfa', 'authTime', 'csrfToken', 'role']);
export class SessionError extends Error {
  constructor(code = 'UNAUTHENTICATED') {
    super(code === 'FORBIDDEN' ? 'Session realm not permitted' : 'Invalid or expired session');
    this.name = 'SessionError';
    this.code = code;
    this.status = code === 'FORBIDDEN' ? 403 : 401;
  }
}
function digest(token) {
  return createHash('sha256').update(token, 'ascii').digest('hex');
}
function validateMetadata(metadata) {
  if (metadata === null || typeof metadata !== 'object' || Array.isArray(metadata)) {
    throw new TypeError('Session metadata must be an object');
  }
  const checked = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (!METADATA_KEYS.has(key)) throw new TypeError('Unsupported session metadata field: ' + key);
    if (value === undefined) continue;
    if (value === null || typeof value === 'boolean' || (typeof value === 'string' && value.length <= 128) ||
        (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0)) {
      checked[key] = value;
    } else {
      throw new TypeError('Invalid session metadata value: ' + key);
    }
  }
  return Object.freeze(checked);
}

// Development-only in-memory session registry. issue() is a TRUSTED, internal
// adapter operation after identity verification; do not expose it as login.
// Production needs a verified identity provider, distributed persistence,
// secure token delivery, rate limits and device/account revocation.
export class SessionRegistry {
  #sessions = new Map();
  #now;
  #ttl;
  #limit;
  constructor({ now = Date.now, ttlMs = DEFAULT_TTL_MS, maxSessions = MAX_SESSIONS } = {}) {
    if (typeof now !== 'function') throw new TypeError('Clock must be callable');
    if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > MAX_TTL_MS) throw new RangeError('Invalid session TTL');
    if (!Number.isSafeInteger(maxSessions) || maxSessions < 1 || maxSessions > MAX_SESSIONS) throw new RangeError('Invalid session limit');
    this.#now = now;
    this.#ttl = ttlMs;
    this.#limit = maxSessions;
  }
  get ttlMs() { return this.#ttl; }
  get maxSessions() { return this.#limit; }
  #time() {
    const time = this.#now();
    if (!Number.isSafeInteger(time) || time < 0 || time > Number.MAX_SAFE_INTEGER - MAX_TTL_MS) throw new Error('Invalid clock');
    return time;
  }
  issueForVerifiedAccount(accountId, metadata = {}) {
    validateId(accountId);
    const checked = validateMetadata(metadata);
    const now = this.#time();
    for (const [hash, session] of this.#sessions) {
      if (session.expiresAt <= now) this.#sessions.delete(hash);
    }
    if (this.#sessions.size >= this.#limit) throw new Error('Session capacity reached');
    const token = randomBytes(32).toString('hex');
    this.#sessions.set(digest(token), { accountId, expiresAt: now + this.#ttl, metadata: checked });
    return token;
  }
  describe(token) {
    if (typeof token !== 'string' || !TOKEN.test(token)) throw new SessionError();
    const hash = digest(token);
    const session = this.#sessions.get(hash);
    if (!session) throw new SessionError();
    if (session.expiresAt <= this.#time()) {
      this.#sessions.delete(hash);
      throw new SessionError();
    }
    return Object.freeze({
      accountId: session.accountId,
      expiresAt: session.expiresAt,
      sessionHash: hash,
      ...session.metadata,
    });
  }
  authenticate(token) {
    if (typeof token !== 'string' || !TOKEN.test(token)) throw new SessionError();
    const hash = digest(token);
    const session = this.#sessions.get(hash);
    if (!session) throw new SessionError();
    if (session.expiresAt <= this.#time()) {
      this.#sessions.delete(hash);
      throw new SessionError();
    }
    return session.accountId;
  }
  // Independent verification of a previously issued session context against the
  // live registry. Callers must never trust a context object on its own: tokens
  // may be revoked, sessions expire, and metadata may be forged by callers.
  verifySessionContext(context, { realm = 'user' } = {}) {
    if (!context || typeof context !== 'object' || Array.isArray(context)) throw new SessionError();
    if (typeof context.sessionHash !== 'string' || !/^[a-f0-9]{64}$/.test(context.sessionHash)) {
      throw new SessionError();
    }
    const session = this.#sessions.get(context.sessionHash);
    if (!session) throw new SessionError();
    if (session.expiresAt <= this.#time()) {
      this.#sessions.delete(context.sessionHash);
      throw new SessionError();
    }
    if (session.metadata?.realm !== realm || context.realm !== realm) throw new SessionError('FORBIDDEN');
    if (session.accountId !== context.accountId || session.expiresAt !== context.expiresAt) {
      throw new SessionError();
    }
    if ((session.metadata?.deviceId ?? null) !== (context.deviceId ?? null)) throw new SessionError();
    if ((session.metadata?.csrfToken ?? null) !== (context.csrfToken ?? null)) throw new SessionError();
    if (context.mfa !== undefined && session.metadata?.mfa !== context.mfa) throw new SessionError();
    if (context.role !== undefined && (session.metadata?.role ?? null) !== context.role) throw new SessionError();
    return Object.freeze({
      accountId: session.accountId,
      expiresAt: session.expiresAt,
      sessionHash: context.sessionHash,
      ...session.metadata,
    });
  }
  revoke(token) {
    if (typeof token !== 'string' || !TOKEN.test(token)) return false;
    return this.#sessions.delete(digest(token));
  }
  revokeAccount(accountId) {
    validateId(accountId);
    let count = 0;
    for (const [hash, session] of this.#sessions) {
      if (session.accountId === accountId) {
        this.#sessions.delete(hash);
        count++;
      }
    }
    return count;
  }
  revokeWhere(predicate) {
    if (typeof predicate !== 'function') throw new TypeError('Predicate must be callable');
    let count = 0;
    for (const [hash, session] of this.#sessions) {
      if (predicate(Object.freeze({ ...session, metadata: { ...session.metadata } }))) {
        this.#sessions.delete(hash);
        count++;
      }
    }
    return count;
  }
  // Operational listing only: returns no tokens, no hashes, no CSRF secrets.
  listActive({ realm = null, accountId = null } = {}) {
    const now = this.#time();
    const out = [];
    for (const [hash, session] of this.#sessions) {
      if (session.expiresAt <= now) { this.#sessions.delete(hash); continue; }
      if (realm && session.metadata?.realm !== realm) continue;
      if (accountId && session.accountId !== accountId) continue;
      out.push(Object.freeze({
        accountId: session.accountId,
        expiresAt: session.expiresAt,
        realm: session.metadata?.realm ?? null,
        deviceId: session.metadata?.deviceId ?? null,
        mfa: session.metadata?.mfa === true,
        role: session.metadata?.role ?? null,
        authTime: session.metadata?.authTime ?? null,
      }));
    }
    return out.sort((a, b) => (b.authTime ?? 0) - (a.authTime ?? 0) || a.accountId.localeCompare(b.accountId));
  }
}
