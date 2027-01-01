import { validateId } from '../identity.js';
import { randomHex } from './crypto.js';
import { Errors } from './errors.js';

// Device-bound session layer over the trusted SessionRegistry. Both user and
// administrator sessions are opaque 256-bit tokens stored only as SHA-256 digests.
// Realm separation prevents an administrator credential from ever acting as a
// storage bearer token, and vice versa.
export class IdentitySessionManager {
  #sessions;
  #devices;
  #audit;
  #now;
  constructor({ sessions, devices, audit, now = Date.now }) {
    if (!sessions || typeof sessions.describe !== 'function' || typeof sessions.issueForVerifiedAccount !== 'function') {
      throw new TypeError('Trusted session registry required');
    }
    if (devices && typeof devices.assertActive !== 'function') throw new TypeError('Invalid device registry');
    if (!audit || typeof audit.append !== 'function' || typeof now !== 'function') {
      throw new TypeError('Audit log and clock required');
    }
    this.#sessions = sessions;
    this.#devices = devices;
    this.#audit = audit;
    this.#now = now;
  }

  get ttlMs() { return this.#sessions.ttlMs; }
  get maxSessions() { return this.#sessions.maxSessions; }

  async issue(accountId, { deviceId, realm = 'user', mfa = false, role = null } = {}) {
    validateId(accountId);
    if (!['user', 'admin'].includes(realm)) throw Errors.invalidInput('Invalid session realm');
    if (realm === 'user') {
      if (!this.#devices) throw new TypeError('Device registry required for user sessions');
      await this.#devices.assertActive(accountId, deviceId);
    } else if (deviceId !== undefined) {
      validateId(deviceId);
    }
    const csrfToken = randomHex(16);
    const token = this.#sessions.issueForVerifiedAccount(accountId, {
      realm,
      deviceId: deviceId ?? null,
      mfa: Boolean(mfa),
      role: role ?? null,
      csrfToken,
      authTime: this.#now(),
    });
    const info = this.#sessions.describe(token);
    await this.#audit.append({
      actorRealm: realm, actorId: accountId, action: 'session.issued',
      targetType: 'session', targetId: info.sessionHash,
      detail: { deviceId: deviceId ?? null, mfa: Boolean(mfa) },
    });
    return Object.freeze({
      token,
      sessionHash: info.sessionHash,
      accountId,
      deviceId: deviceId ?? null,
      realm,
      mfa: Boolean(mfa),
      role: role ?? null,
      csrfToken,
      expiresAt: info.expiresAt,
    });
  }

  async authenticate(token, { realm = 'user' } = {}) {
    const info = this.#sessions.describe(token);
    if (info.realm !== realm) throw Errors.unauthenticated('Invalid session');
    if (realm === 'user') {
      if (!this.#devices) throw new TypeError('Device registry required for user sessions');
      await this.#devices.assertActive(info.accountId, info.deviceId);
    }
    return Object.freeze({
      accountId: info.accountId,
      deviceId: info.deviceId ?? null,
      realm: info.realm,
      mfa: info.mfa === true,
      role: info.role ?? null,
      csrfToken: info.csrfToken ?? null,
      sessionHash: info.sessionHash,
      expiresAt: info.expiresAt,
    });
  }

  // Re-validates a context against the live session registry and device state.
  // Storage and Drive operations call this on every request; no context object
  // is trusted merely because it was minted earlier.
  async verifyContext(context, { realm = 'user' } = {}) {
    const info = this.#sessions.verifySessionContext(context, { realm });
    if (realm === 'user') {
      if (!this.#devices) throw new TypeError('Device registry required for user sessions');
      await this.#devices.assertActive(info.accountId, info.deviceId);
    }
    return Object.freeze({
      accountId: info.accountId,
      deviceId: info.deviceId ?? null,
      realm: info.realm,
      mfa: info.mfa === true,
      role: info.role ?? null,
      csrfToken: info.csrfToken ?? null,
      sessionHash: info.sessionHash,
      expiresAt: info.expiresAt,
    });
  }

  async rotate(token, { realm = 'user' } = {}) {
    const current = await this.authenticate(token, { realm });
    this.#sessions.revoke(token);
    await this.#audit.append({
      actorRealm: current.realm, actorId: current.accountId, action: 'session.rotated',
      targetType: 'session', targetId: current.sessionHash,
    });
    return this.issue(current.accountId, {
      deviceId: current.deviceId,
      realm: current.realm,
      mfa: current.mfa,
      role: current.role,
    });
  }

  revoke(token) {
    return this.#sessions.revoke(token);
  }

  revokeAccount(accountId) {
    validateId(accountId);
    return this.#sessions.revokeAccount(accountId);
  }

  async revokeDevice(accountId, deviceId, actor = { realm: 'user', actorId: accountId }) {
    validateId(accountId);
    validateId(deviceId);
    const revoked = this.#sessions.revokeWhere(session =>
      session.accountId === accountId && session.metadata?.realm === 'user' && session.metadata?.deviceId === deviceId
    );
    if (revoked) {
      await this.#audit.append({
        actorRealm: actor?.realm ?? 'user', actorId: actor?.actorId ?? accountId,
        action: 'session.revoked_device',
        targetType: 'device', targetId: deviceId, detail: { revoked, accountId },
      });
    }
    return revoked;
  }

  // Operational metadata only. Never returns tokens, hashes, or CSRF secrets.
  listActive({ realm = null, accountId = null } = {}) {
    return this.#sessions.listActive({ realm, accountId });
  }

  async revokeAllUserSessions(actor) {
    const revoked = this.#sessions.revokeWhere(session => session.metadata?.realm === 'user');
    if (revoked > 0) {
      await this.#audit.append({
        actorRealm: actor?.realm ?? 'admin', actorId: actor?.actorId ?? null,
        action: 'session.revoked_all_user',
        targetType: 'session', targetId: null, detail: { revoked },
      });
    }
    return revoked;
  }
}
