import { constantTimeEqual, randomHex, sha256Hex, validatePassword } from './crypto.js';
import { Errors } from './errors.js';

const DEFAULT_TTL_MS = 15 * 60 * 1000;
const MAX_ATTEMPTS = 5;
const MAX_CHALLENGES = 2000;
const KINDS = new Set(['email_verification', 'account_recovery']);

// Development-only delivery sink. Challenges are real high-entropy secrets;
// exposing them locally is an explicit development affordance, never simulated delivery.
export class DevOutbox {
  #messages = [];
  #limit;
  constructor({ limit = 200 } = {}) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) throw new RangeError('Invalid outbox limit');
    this.#limit = limit;
  }
  deliver(message) {
    this.#messages.push(Object.freeze({ ...message, deliveredAt: Date.now() }));
    if (this.#messages.length > this.#limit) this.#messages.shift();
  }
  list({ kind, destination } = {}) {
    return this.#messages.filter(m =>
      (!kind || m.kind === kind) && (!destination || m.destination === destination)
    ).map(m => ({ ...m }));
  }
}

export class ChallengeService {
  #store;
  #outbox;
  #now;
  #ttlMs;
  constructor({ store, outbox, now = Date.now, ttlMs = DEFAULT_TTL_MS }) {
    if (!store || typeof store.update !== 'function') throw new TypeError('State store required');
    if (!outbox || typeof outbox.deliver !== 'function') throw new TypeError('Delivery adapter required');
    if (typeof now !== 'function' || !Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > 60 * 60 * 1000) {
      throw new RangeError('Invalid challenge configuration');
    }
    this.#store = store;
    this.#outbox = outbox;
    this.#now = now;
    this.#ttlMs = ttlMs;
  }

  issue({ kind, destination, subjectId = null }) {
    if (!KINDS.has(kind)) throw Errors.invalidInput('Unsupported challenge kind');
    if (typeof destination !== 'string' || destination.length < 3 || destination.length > 254) {
      throw Errors.invalidInput('Invalid challenge destination');
    }
    const code = randomHex(16); // 128 bits, thin-spaced for manual entry in dev
    const challengeId = randomHex(16);
    const expiresAt = this.#now() + this.#ttlMs;
    return this.#store.update(state => {
      for (const [id, record] of Object.entries(state.challenges)) {
        if (record.expiresAt <= this.#now() || record.used) delete state.challenges[id];
      }
      if (Object.keys(state.challenges).length >= MAX_CHALLENGES) throw Errors.rateLimited();
      state.challenges[challengeId] = {
        digest: sha256Hex(code),
        kind,
        destination,
        subjectId,
        expiresAt,
        attempts: 0,
        used: false,
      };
      this.#outbox.deliver({ challengeId, kind, destination, code, expiresAt });
      return { challengeId, expiresAt };
    });
  }

  async verify({ challengeId, code, kind }) {
    if (!KINDS.has(kind)) throw Errors.invalidInput('Unsupported challenge kind');
    try { validatePassword(code); } catch { throw Errors.invalidInput('Invalid verification code'); }
    if (typeof challengeId !== 'string' || !/^[a-f0-9]{32}$/.test(challengeId)) {
      throw Errors.invalidInput('Invalid verification challenge');
    }
    // Persist every attempt (including failures) by returning a result from the
    // store mutator and throwing only after the atomic write has committed.
    const result = await this.#store.update(state => {
      const record = state.challenges[challengeId];
      if (!record || record.kind !== kind || record.used) return { error: Errors.invalidInput('Invalid or expired verification challenge') };
      if (record.expiresAt <= this.#now()) {
        record.used = true;
        return { error: Errors.invalidInput('Invalid or expired verification challenge') };
      }
      if (record.attempts >= MAX_ATTEMPTS) {
        record.used = true;
        return { error: Errors.rateLimited() };
      }
      record.attempts++;
      if (!constantTimeEqual(record.digest, sha256Hex(code))) {
        if (record.attempts >= MAX_ATTEMPTS) record.used = true;
        return { error: Errors.invalidInput('Invalid or expired verification challenge') };
      }
      record.used = true;
      return { subjectId: record.subjectId, destination: record.destination };
    });
    if (result.error) throw result.error;
    return { subjectId: result.subjectId, destination: result.destination };
  }
}
