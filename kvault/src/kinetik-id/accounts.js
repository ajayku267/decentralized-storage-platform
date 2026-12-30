import { generateTotpSecret, authenticatorUri, verifyTotp } from './totp.js';
import { constantTimeEqual, hashPassword, randomHex, sha256Hex, validatePassword, verifyPassword, verifyPasswordOrDummy } from './crypto.js';
import { digestEmail } from './store.js';
import { Errors } from './errors.js';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const RECOVERY_CODE_COUNT = 8;
const RECOVERY_CODE_BYTES = 10; // 80 bits per single-use code

function normalizeEmail(email) {
  if (typeof email !== 'string') throw Errors.invalidInput('Email is required');
  const normalized = email.trim().toLowerCase();
  if (normalized.length > 254 || !EMAIL_PATTERN.test(normalized)) throw Errors.invalidInput('Invalid email address');
  return normalized;
}

function sanitizeAccount(account) {
  return Object.freeze({
    accountId: account.accountId,
    email: account.email,
    displayName: account.displayName,
    status: account.status,
    emailVerifiedAt: account.emailVerifiedAt,
    mfaEnabled: account.mfa.enabled,
    recoveryCodesRemaining: account.mfa.recoveryCodes.filter(c => !c.usedAt).length,
    createdAt: account.createdAt,
    updatedAt: account.updatedAt,
  });
}

function consumeRecoveryCode(mfa, code, now) {
  if (typeof code !== 'string') return false;
  const target = sha256Hex(code.trim().toUpperCase());
  let used = false;
  for (const entry of mfa.recoveryCodes) {
    if (constantTimeEqual(entry.digest, target)) {
      if (entry.usedAt) return false;
      entry.usedAt = now;
      used = true;
    }
  }
  return used;
}

export class AccountRegistry {
  #store;
  #challenges;
  #audit;
  #now;
  #issuer;
  #onCredentialsReset;
  constructor({ store, challenges, audit, now = Date.now, issuer = 'KINETIK ID (dev)', onCredentialsReset }) {
    if (!store || !challenges || !audit || typeof now !== 'function') throw new TypeError('Account registry dependencies required');
    this.#store = store;
    this.#challenges = challenges;
    this.#audit = audit;
    this.#now = now;
    this.#issuer = issuer;
    this.#onCredentialsReset = onCredentialsReset;
  }

  async register({ email, password, displayName } = {}) {
    const normalized = normalizeEmail(email);
    validatePassword(password);
    if (displayName !== undefined && (typeof displayName !== 'string' || displayName.length > 128)) {
      throw Errors.invalidInput('Invalid display name');
    }
    const emailDigest = digestEmail(normalized);
    const exists = await this.#store.read(state =>
      Object.values(state.accounts).some(a => a.emailDigest === emailDigest)
    );
    if (exists) {
      await verifyPasswordOrDummy(password, null);
      throw Errors.conflict('Account already exists');
    }
    const passwordHash = await hashPassword(password);
    const now = this.#now();
    const accountId = randomHex(16);
    const challenge = await this.#challenges.issue({
      kind: 'email_verification',
      destination: normalized,
      subjectId: accountId,
    });
    try {
      await this.#store.update(state => {
        if (Object.values(state.accounts).some(a => a.emailDigest === emailDigest)) throw Errors.conflict('Account already exists');
        state.accounts[accountId] = {
          accountId,
          email: normalized,
          emailDigest,
          displayName: displayName ?? null,
          status: 'pending_verification',
          passwordHash,
          emailVerifiedAt: null,
          createdAt: now,
          updatedAt: now,
          failedAttempts: 0,
          lockedUntil: 0,
          mfa: { enabled: false, secret: null, pendingSecret: null, recoveryCodes: [] },
        };
      });
    } catch (error) {
      if (error.code === 'CONFLICT') await verifyPasswordOrDummy(password, null);
      throw error;
    }
    await this.#audit.append({
      actorRealm: 'self', actorId: accountId, action: 'account.registered',
      targetType: 'account', targetId: accountId, outcome: 'pending_verification',
      detail: { emailDigest },
    });
    return { accountId, verificationChallengeId: challenge.challengeId, expiresAt: challenge.expiresAt };
  }

  async verifyEmail({ challengeId, code } = {}) {
    const { subjectId } = await this.#challenges.verify({ challengeId, code, kind: 'email_verification' });
    if (!subjectId) throw Errors.invalidInput('Invalid verification challenge');
    const now = this.#now();
    await this.#store.update(state => {
      const account = state.accounts[subjectId];
      if (!account) throw Errors.notFound('Account not found');
      account.status = 'active';
      account.emailVerifiedAt = now;
      account.updatedAt = now;
    });
    await this.#audit.append({
      actorRealm: 'self', actorId: subjectId, action: 'account.email_verified',
      targetType: 'account', targetId: subjectId,
    });
    return { accountId: subjectId, verified: true };
  }

  async authenticate({ email, password, totpCode, recoveryCode } = {}) {
    const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
    const emailDigest = digestEmail(normalized);
    const now = this.#now();
    const snapshot = await this.#store.read(state =>
      Object.values(state.accounts).find(a => a.emailDigest === emailDigest) ?? null
    );
    if (!snapshot) {
      await verifyPasswordOrDummy(typeof password === 'string' ? password : '', null);
      throw Errors.unauthenticated('Invalid credentials');
    }
    if (snapshot.status !== 'active' || !snapshot.emailVerifiedAt) {
      throw Errors.unauthenticated('Account is not active or verified');
    }
    if (snapshot.lockedUntil > now) throw Errors.rateLimited();

    const passwordValid = await verifyPassword(typeof password === 'string' ? password : '', snapshot.passwordHash);
    if (!passwordValid) {
      await this.#recordFailure(snapshot.accountId, now);
      throw Errors.unauthenticated('Invalid credentials');
    }

    let usedRecoveryCode = false;
    if (snapshot.mfa.enabled) {
      const totpValid = typeof totpCode === 'string' && verifyTotp(snapshot.mfa.secret, totpCode, { time: now });
      if (!totpValid) {
        await this.#store.update(state => {
          const account = state.accounts[snapshot.accountId];
          if (account && account.mfa.enabled) {
            usedRecoveryCode = consumeRecoveryCode(account.mfa, recoveryCode, now);
          }
        });
        if (!usedRecoveryCode) {
          await this.#recordFailure(snapshot.accountId, now);
          throw Errors.mfaRequired();
        }
      }
    }

    await this.#store.update(state => {
      const account = state.accounts[snapshot.accountId];
      if (!account || account.status !== 'active' || account.lockedUntil > this.#now()) {
        throw Errors.unauthenticated('Account is not active');
      }
      account.failedAttempts = 0;
      account.lockedUntil = 0;
      account.updatedAt = this.#now();
    });
    await this.#audit.append({
      actorRealm: 'user', actorId: snapshot.accountId, action: 'account.login',
      targetType: 'account', targetId: snapshot.accountId,
      detail: { mfa: snapshot.mfa.enabled, recovery: usedRecoveryCode },
    });
    return { accountId: snapshot.accountId, mfaEnabled: snapshot.mfa.enabled };
  }

  async #recordFailure(accountId, now) {
    await this.#store.update(state => {
      const account = state.accounts[accountId];
      if (!account) return;
      account.failedAttempts = now > (account.lockedUntil || 0) ? 1 : account.failedAttempts + 1;
      if (account.failedAttempts >= MAX_FAILED_ATTEMPTS) account.lockedUntil = now + LOCKOUT_MS;
    });
    await this.#audit.append({
      actorRealm: 'user', actorId: accountId, action: 'account.login_failed',
      targetType: 'account', targetId: accountId, outcome: 'denied',
    });
  }

  async getAccount(accountId) {
    return this.#store.read(state => {
      const account = state.accounts[accountId];
      if (!account) throw Errors.notFound('Account not found');
      return sanitizeAccount(account);
    });
  }

  async findAccountByEmail(email) {
    const digest = digestEmail(normalizeEmail(email));
    return this.#store.read(state => {
      const account = Object.values(state.accounts).find(a => a.emailDigest === digest);
      return account ? sanitizeAccount(account) : null;
    });
  }

  async listAccounts({ limit = 100 } = {}) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500) throw Errors.invalidInput('Invalid limit');
    return this.#store.read(state =>
      Object.values(state.accounts).slice(0, limit).map(sanitizeAccount)
    );
  }

  async setStatus(accountId, status, actor) {
    if (!['active', 'disabled'].includes(status)) throw Errors.invalidInput('Invalid account status');
    await this.#store.update(state => {
      const account = state.accounts[accountId];
      if (!account) throw Errors.notFound('Account not found');
      account.status = status;
      account.updatedAt = this.#now();
    });
    if (status === 'disabled' && typeof this.#onCredentialsReset === 'function') {
      await this.#onCredentialsReset(accountId);
    }
    await this.#audit.append({
      actorRealm: 'admin', actorId: actor?.adminId ?? null, action: 'account.status_changed',
      targetType: 'account', targetId: accountId, detail: { status },
    });
  }

  async startMfaEnrollment(accountId) {
    const secret = generateTotpSecret();
    await this.#store.update(state => {
      const account = state.accounts[accountId];
      if (!account || account.status !== 'active') throw Errors.notFound('Active account required');
      account.mfa.pendingSecret = secret;
    });
    const account = await this.getAccount(accountId);
    return { secret, otpauthUri: authenticatorUri({ issuer: this.#issuer, account: account.email, secret }) };
  }

  async confirmMfaEnrollment(accountId, { totpCode } = {}) {
    const codes = Array.from({ length: RECOVERY_CODE_COUNT }, () => randomHex(RECOVERY_CODE_BYTES).toUpperCase());
    const now = this.#now();
    await this.#store.update(state => {
      const account = state.accounts[accountId];
      if (!account || !account.mfa.pendingSecret) throw Errors.invalidInput('No MFA enrollment in progress');
      if (!verifyTotp(account.mfa.pendingSecret, totpCode, { time: now })) throw Errors.invalidInput('Invalid authenticator code');
      account.mfa.enabled = true;
      account.mfa.secret = account.mfa.pendingSecret;
      account.mfa.pendingSecret = null;
      account.mfa.recoveryCodes = codes.map(code => ({ digest: sha256Hex(code), createdAt: now, usedAt: null }));
      account.updatedAt = now;
    });
    await this.#audit.append({
      actorRealm: 'user', actorId: accountId, action: 'account.mfa_enabled',
      targetType: 'account', targetId: accountId,
    });
    return { recoveryCodes: codes };
  }

  async disableMfa(accountId, { password, totpCode, recoveryCode } = {}) {
    const account = await this.#store.read(state => state.accounts[accountId]);
    if (!account || account.status !== 'active') throw Errors.notFound('Active account required');
    if (!await verifyPassword(typeof password === 'string' ? password : '', account.passwordHash)) {
      throw Errors.unauthenticated('Invalid credentials');
    }
    if (account.mfa.enabled) {
      const valid = (typeof totpCode === 'string' && verifyTotp(account.mfa.secret, totpCode, { time: this.#now() })) ||
        consumeRecoveryCode(account.mfa, recoveryCode, this.#now());
      if (!valid) throw Errors.mfaRequired();
    }
    await this.#store.update(state => {
      const target = state.accounts[accountId];
      target.mfa = { enabled: false, secret: null, pendingSecret: null, recoveryCodes: [] };
      target.updatedAt = this.#now();
    });
    await this.#audit.append({
      actorRealm: 'user', actorId: accountId, action: 'account.mfa_disabled',
      targetType: 'account', targetId: accountId,
    });
  }

  async beginRecovery({ email } = {}) {
    const normalized = normalizeEmail(email);
    const digest = digestEmail(normalized);
    const account = await this.#store.read(state =>
      Object.values(state.accounts).find(a => a.emailDigest === digest) ?? null
    );
    // Always issue a real challenge to avoid revealing whether an account exists.
    const challenge = await this.#challenges.issue({
      kind: 'account_recovery',
      destination: normalized,
      subjectId: account?.accountId ?? null,
    });
    await this.#audit.append({
      actorRealm: 'public', actorId: null, action: 'account.recovery_started',
      targetType: 'account', targetId: account?.accountId ?? null,
    });
    return { challengeId: challenge.challengeId, expiresAt: challenge.expiresAt };
  }

  async completeRecovery({ challengeId, code, newPassword } = {}) {
    const { subjectId } = await this.#challenges.verify({ challengeId, code, kind: 'account_recovery' });
    if (!subjectId) throw Errors.invalidInput('Invalid recovery challenge');
    validatePassword(newPassword);
    const passwordHash = await hashPassword(newPassword);
    const now = this.#now();
    const status = await this.#store.update(state => {
      const account = state.accounts[subjectId];
      if (!account || account.status === 'disabled') throw Errors.notFound('Account unavailable');
      account.passwordHash = passwordHash;
      account.failedAttempts = 0;
      account.lockedUntil = 0;
      account.mfa = { enabled: false, secret: null, pendingSecret: null, recoveryCodes: [] };
      account.status = account.emailVerifiedAt ? 'active' : 'pending_verification';
      account.updatedAt = now;
      return account.status;
    });
    if (typeof this.#onCredentialsReset === 'function') await this.#onCredentialsReset(subjectId);
    await this.#audit.append({
      actorRealm: 'self', actorId: subjectId, action: 'account.recovered',
      targetType: 'account', targetId: subjectId, detail: { status },
    });
    return { accountId: subjectId, status, mfaResetRequired: true };
  }
}
