import { authenticatorUri, generateTotpSecret, verifyTotp } from './totp.js';
import { constantTimeEqual, hashPassword, randomHex, sha256Hex, validatePassword, verifyPassword, verifyPasswordOrDummy } from './crypto.js';
import { digestEmail } from './store.js';
import { Errors } from './errors.js';
import { hasPermission, validateRole } from './rbac.js';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const RECOVERY_CODE_COUNT = 8;

function normalizeEmail(email) {
  if (typeof email !== 'string') throw Errors.invalidInput('Email is required');
  const normalized = email.trim().toLowerCase();
  if (normalized.length > 254 || !EMAIL_PATTERN.test(normalized)) throw Errors.invalidInput('Invalid email address');
  return normalized;
}

function sanitizeAdmin(admin) {
  return Object.freeze({
    adminId: admin.adminId,
    email: admin.email,
    role: admin.role,
    status: admin.status,
    mfaEnrolled: admin.mfa.enrolled,
    createdAt: admin.createdAt,
    updatedAt: admin.updatedAt,
  });
}

// Administrator identity lives in its own store and its own session registry.
// Authentication always requires a password plus TOTP (or a single-use recovery
// code). Roles are deny-by-default and contain no data-plane permissions.
export class AdminRegistry {
  #store;
  #sessions;
  #audit;
  #now;
  #issuer;
  constructor({ store, sessions, audit, now = Date.now, issuer = 'KINETIK Admin (dev)' }) {
    if (!store || !sessions || !audit || typeof now !== 'function') throw new TypeError('Admin registry dependencies required');
    this.#store = store;
    this.#sessions = sessions;
    this.#audit = audit;
    this.#now = now;
    this.#issuer = issuer;
  }

  async provision({ email, password, role } = {}) {
    const normalized = normalizeEmail(email);
    validatePassword(password);
    validateRole(role);
    const digest = digestEmail(normalized);
    const passwordHash = await hashPassword(password);
    const adminId = randomHex(16);
    const secret = generateTotpSecret();
    const now = this.#now();
    try {
      await this.#store.update(state => {
        if (Object.values(state.admins).some(a => a.emailDigest === digest)) throw Errors.conflict('Administrator already exists');
        state.admins[adminId] = {
          adminId,
          email: normalized,
          emailDigest: digest,
          role,
          status: 'pending_mfa',
          passwordHash,
          createdAt: now,
          updatedAt: now,
          failedAttempts: 0,
          lockedUntil: 0,
          mfa: { enrolled: false, secret: null, pendingSecret: secret, recoveryCodes: [] },
        };
      });
    } catch (error) {
      if (error.code === 'CONFLICT') await verifyPasswordOrDummy(password, null);
      throw error;
    }
    await this.#audit.append({
      actorRealm: 'system', actorId: null, action: 'admin.provisioned',
      targetType: 'admin', targetId: adminId, detail: { role },
    });
    return {
      adminId,
      role,
      secret,
      otpauthUri: authenticatorUri({ issuer: this.#issuer, account: normalized, secret }),
    };
  }

  async confirmMfa({ adminId, totpCode } = {}) {
    const codes = Array.from({ length: RECOVERY_CODE_COUNT }, () => randomHex(10).toUpperCase());
    const now = this.#now();
    await this.#store.update(state => {
      const admin = state.admins[adminId];
      if (!admin || admin.status !== 'pending_mfa' || !admin.mfa.pendingSecret) {
        throw Errors.invalidInput('No MFA enrollment in progress');
      }
      if (!verifyTotp(admin.mfa.pendingSecret, totpCode, { time: now })) throw Errors.invalidInput('Invalid authenticator code');
      admin.mfa.enrolled = true;
      admin.mfa.secret = admin.mfa.pendingSecret;
      admin.mfa.pendingSecret = null;
      admin.mfa.recoveryCodes = codes.map(code => ({ digest: sha256Hex(code), usedAt: null }));
      admin.status = 'active';
      admin.updatedAt = now;
    });
    await this.#audit.append({
      actorRealm: 'system', actorId: null, action: 'admin.mfa_enrolled',
      targetType: 'admin', targetId: adminId,
    });
    return { adminId, recoveryCodes: codes };
  }

  async authenticate({ email, password, totpCode, recoveryCode } = {}) {
    const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
    const digest = digestEmail(normalized);
    const now = this.#now();
    const admin = await this.#store.read(state =>
      Object.values(state.admins).find(a => a.emailDigest === digest) ?? null
    );
    if (!admin) {
      await verifyPasswordOrDummy(typeof password === 'string' ? password : '', null);
      throw Errors.unauthenticated('Invalid administrator credentials');
    }
    if (admin.status !== 'active' || !admin.mfa.enrolled) {
      await verifyPasswordOrDummy(typeof password === 'string' ? password : '', admin.passwordHash);
      throw Errors.mfaRequired();
    }
    if (admin.lockedUntil > now) throw Errors.rateLimited();
    if (!await verifyPassword(typeof password === 'string' ? password : '', admin.passwordHash)) {
      await this.#recordFailure(admin.adminId, now);
      throw Errors.unauthenticated('Invalid administrator credentials');
    }

    let usedRecovery = false;
    const totpValid = typeof totpCode === 'string' && verifyTotp(admin.mfa.secret, totpCode, { time: now });
    if (!totpValid) {
      await this.#store.update(state => {
        const target = state.admins[admin.adminId];
        if (!target || !target.mfa.enrolled) return;
        if (typeof recoveryCode === 'string') {
          const candidate = sha256Hex(recoveryCode.trim().toUpperCase());
          for (const entry of target.mfa.recoveryCodes) {
            if (constantTimeEqual(entry.digest, candidate) && !entry.usedAt) {
              entry.usedAt = now;
              usedRecovery = true;
            }
          }
        }
      });
      if (!usedRecovery) {
        await this.#recordFailure(admin.adminId, now);
        throw Errors.mfaRequired();
      }
    }

    await this.#store.update(state => {
      const target = state.admins[admin.adminId];
      if (!target || target.status !== 'active' || target.lockedUntil > this.#now()) {
        throw Errors.unauthenticated('Administrator unavailable');
      }
      target.failedAttempts = 0;
      target.lockedUntil = 0;
      target.updatedAt = this.#now();
    });
    const session = await this.#sessions.issue(admin.adminId, {
      realm: 'admin', mfa: true, role: admin.role,
    });
    await this.#audit.append({
      actorRealm: 'admin', actorId: admin.adminId, action: 'admin.login',
      targetType: 'admin', targetId: admin.adminId,
      detail: { role: admin.role, recovery: usedRecovery },
    });
    return session;
  }

  async #recordFailure(adminId, now) {
    await this.#store.update(state => {
      const admin = state.admins[adminId];
      if (!admin) return;
      admin.failedAttempts = now > (admin.lockedUntil || 0) ? 1 : admin.failedAttempts + 1;
      if (admin.failedAttempts >= MAX_FAILED_ATTEMPTS) admin.lockedUntil = now + LOCKOUT_MS;
    });
    await this.#audit.append({
      actorRealm: 'admin', actorId: adminId, action: 'admin.login_failed',
      targetType: 'admin', targetId: adminId, outcome: 'denied',
    });
  }

  async authorize(token, permission, actorContext) {
    const ctx = await this.#sessions.authenticate(token, { realm: 'admin' });
    if (!ctx.mfa) throw Errors.mfaRequired();
    if (permission !== undefined && !hasPermission(ctx.role, permission)) {
      await this.#audit.append({
        actorRealm: 'admin', actorId: ctx.accountId, action: 'admin.permission_denied',
        targetType: 'admin', targetId: ctx.accountId, outcome: 'denied',
        detail: { required: permission, role: ctx.role },
      });
      throw Errors.forbidden('Insufficient administrator permissions');
    }
    if (actorContext && actorContext.sessionHash !== ctx.sessionHash) {
      throw Errors.forbidden('Session mismatch');
    }
    return ctx;
  }

  async getAdmin(adminId) {
    return this.#store.read(state => {
      const admin = state.admins[adminId];
      if (!admin) throw Errors.notFound('Administrator not found');
      return sanitizeAdmin(admin);
    });
  }

  async listAdmins() {
    return this.#store.read(state => Object.values(state.admins).map(sanitizeAdmin));
  }

  async setStatus(adminId, status, actor) {
    if (!['active', 'disabled'].includes(status)) throw Errors.invalidInput('Invalid status');
    await this.#store.update(state => {
      const admin = state.admins[adminId];
      if (!admin) throw Errors.notFound('Administrator not found');
      admin.status = status;
      admin.updatedAt = this.#now();
    });
    if (status === 'disabled') this.#sessions.revokeAccount(adminId);
    await this.#audit.append({
      actorRealm: 'admin', actorId: actor?.accountId ?? null, action: 'admin.status_changed',
      targetType: 'admin', targetId: adminId, detail: { status },
    });
  }
}
