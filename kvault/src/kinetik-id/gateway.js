import { validateEnvelope } from '../envelope.js';
import { validateId } from '../identity.js';
import { Errors, IdentityError } from './errors.js';

// Data-plane gateway: tenant ownership is derived exclusively from a verified,
// CURRENT user session. Every operation re-checks the session against the live
// registry and active device state, so forged, expired or revoked contexts are
// rejected even if they were previously valid. Administrator sessions are
// rejected unconditionally, and no method accepts an owner from the caller.
export class StorageGateway {
  #sessions;
  #store;
  #usageStore;
  #audit;
  #quotaBytes;
  #queues = new Map();
  constructor({ sessions, store, usageStore = null, audit, quotaBytes = 64 * 1024 * 1024 }) {
    if (!sessions || typeof sessions.verifyContext !== 'function') {
      throw new TypeError('Session verifier required');
    }
    if (!store || typeof store.list !== 'function' || !audit) {
      throw new TypeError('Storage gateway dependencies required');
    }
    if (usageStore && typeof usageStore.update !== 'function') {
      throw new TypeError('Invalid usage ledger');
    }
    if (!Number.isSafeInteger(quotaBytes) || quotaBytes < 256 || quotaBytes > 1024 * 1024 * 1024) {
      throw new RangeError('Invalid quota');
    }
    this.#sessions = sessions;
    this.#store = store;
    this.#usageStore = usageStore;
    this.#audit = audit;
    this.#quotaBytes = quotaBytes;
  }

  get quotaBytes() { return this.#quotaBytes; }

  async #context(ctx) {
    if (!ctx || ctx.realm !== 'user') {
      throw Errors.forbidden('Storage requires a verified user session');
    }
    const verified = await this.#sessions.verifyContext(ctx, { realm: 'user' });
    validateId(verified.accountId);
    return verified;
  }

  // Authoritative quota is the sum of published envelope bytes in the account
  // namespace. The optional usage ledger is only a reconciled cache: it is
  // rebuilt from actual stored objects after every mutation and on reads, so a
  // crash or failed write can never leave quota permanently overstated or drifted.
  async #measure(accountId) {
    const objects = await this.#store.list(accountId);
    let bytes = 0;
    for (const entry of objects) bytes += entry.bytes;
    return { bytes, objects };
  }

  async #reconcile(accountId) {
    if (!this.#usageStore) return;
    const { bytes } = await this.#measure(accountId);
    await this.#usageStore.update(state => {
      state.usage ??= {};
      if (bytes === 0) delete state.usage[accountId];
      else state.usage[accountId] = bytes;
    });
  }

  async #safeReconcile(accountId) {
    try {
      await this.#reconcile(accountId);
    } catch (error) {
      // The authoritative listing self-heals on the next operation; do not mask
      // the primary operation's error with a ledger write failure.
      console.error('[kvault] usage ledger reconciliation failed:', error?.message);
    }
  }

  #serialize(accountId, operation) {
    const previous = this.#queues.get(accountId) ?? Promise.resolve();
    const next = previous.then(operation, operation);
    const settled = next.then(() => undefined, () => undefined);
    this.#queues.set(accountId, settled);
    settled.then(() => {
      if (this.#queues.get(accountId) === settled) this.#queues.delete(accountId);
    });
    return next;
  }

  async #write(ctx, objectId, envelope, mode) {
    const owner = await this.#context(ctx);
    validateId(objectId);
    const value = validateEnvelope(envelope);
    return this.#serialize(owner.accountId, async () => {
      try {
        const { bytes: used, objects } = await this.#measure(owner.accountId);
        const previous = mode === 'replace'
          ? (objects.find(o => o.objectId === objectId)?.bytes ?? 0)
          : 0;
        if (used - previous + value.length > this.#quotaBytes) throw new IdentityQuotaError();
        const result = mode === 'replace'
          ? await this.#store.replace(owner.accountId, objectId, value)
          : await this.#store.put(owner.accountId, objectId, value);
        await this.#audit.append({
          actorRealm: 'user', actorId: owner.accountId,
          action: mode === 'replace' ? 'object.replace' : 'object.put',
          targetType: 'object', targetId: objectId,
          detail: { deviceId: owner.deviceId, bytes: value.length, previousBytes: previous },
        });
        return result;
      } finally {
        await this.#safeReconcile(owner.accountId);
      }
    });
  }

  async put(ctx, objectId, envelope) {
    return this.#write(ctx, objectId, envelope, 'put');
  }

  // Internal control-object replacement (encrypted Drive manifest only). The
  // HTTP API never accepts an objectId for replacement; DriveService derives it
  // from the verified account ID and guards updates with a version CAS.
  async replace(ctx, objectId, envelope) {
    return this.#write(ctx, objectId, envelope, 'replace');
  }

  async get(ctx, objectId) {
    const owner = await this.#context(ctx);
    validateId(objectId);
    const value = await this.#store.get(owner.accountId, objectId);
    await this.#audit.append({
      actorRealm: 'user', actorId: owner.accountId, action: 'object.get',
      targetType: 'object', targetId: objectId,
      detail: { deviceId: owner.deviceId, bytes: value.length },
    });
    return value;
  }

  async remove(ctx, objectId) {
    const owner = await this.#context(ctx);
    validateId(objectId);
    return this.#serialize(owner.accountId, async () => {
      try {
        let bytes = 0;
        try {
          bytes = (await this.#store.get(owner.accountId, objectId)).length;
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
        const removed = await this.#store.remove(owner.accountId, objectId);
        if (removed) {
          await this.#audit.append({
            actorRealm: 'user', actorId: owner.accountId, action: 'object.remove',
            targetType: 'object', targetId: objectId,
            detail: { deviceId: owner.deviceId, bytes },
          });
        }
        return removed;
      } finally {
        await this.#safeReconcile(owner.accountId);
      }
    });
  }

  async usage(ctx) {
    const owner = await this.#context(ctx);
    await this.#safeReconcile(owner.accountId);
    const { bytes, objects } = await this.#measure(owner.accountId);
    return { bytes, quotaBytes: this.#quotaBytes, objects: objects.length };
  }

  async authenticate(token) {
    const ctx = await this.#sessions.authenticate(token, { realm: 'user' });
    return this.#context(ctx);
  }
}

export class IdentityQuotaError extends IdentityError {
  constructor() {
    super('QUOTA_EXCEEDED', 'Storage quota exceeded', 413);
    this.name = 'IdentityQuotaError';
  }
}
