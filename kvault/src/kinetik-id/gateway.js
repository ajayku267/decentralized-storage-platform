import { validateEnvelope } from '../envelope.js';
import { validateId } from '../identity.js';
import { Errors, IdentityError } from './errors.js';

// Data-plane gateway: tenant ownership is derived exclusively from a verified
// user session context. Administrator sessions are rejected unconditionally,
// and no method accepts an account ID or owner from the caller.
export class StorageGateway {
  #sessions;
  #store;
  #usageStore;
  #audit;
  #quotaBytes;
  constructor({ sessions, store, usageStore, audit, quotaBytes = 64 * 1024 * 1024 }) {
    if (!sessions || !store || !usageStore || !audit) throw new TypeError('Storage gateway dependencies required');
    if (!Number.isSafeInteger(quotaBytes) || quotaBytes < 1024 || quotaBytes > 1024 * 1024 * 1024) {
      throw new RangeError('Invalid quota');
    }
    this.#sessions = sessions;
    this.#store = store;
    this.#usageStore = usageStore;
    this.#audit = audit;
    this.#quotaBytes = quotaBytes;
  }

  #context(ctx) {
    if (!ctx || ctx.realm !== 'user' || typeof ctx.accountId !== 'string') {
      throw Errors.forbidden('Storage requires a verified user session');
    }
    validateId(ctx.accountId);
    return ctx;
  }

  async put(ctx, objectId, envelope) {
    const owner = this.#context(ctx);
    validateId(objectId);
    const value = validateEnvelope(envelope);
    await this.#usageStore.update(state => {
      state.usage ??= {};
      const used = state.usage[owner.accountId] ?? 0;
      if (used + value.length > this.#quotaBytes) {
        throw new IdentityQuotaError();
      }
      state.usage[owner.accountId] = used + value.length;
    });
    try {
      const result = await this.#store.put(owner.accountId, objectId, value);
      await this.#audit.append({
        actorRealm: 'user', actorId: owner.accountId, action: 'object.put',
        targetType: 'object', targetId: objectId,
        detail: { deviceId: owner.deviceId, bytes: value.length },
      });
      return result;
    } catch (error) {
      await this.#usageStore.update(state => {
        state.usage[owner.accountId] = Math.max(0, (state.usage[owner.accountId] ?? 0) - value.length);
      });
      throw error;
    }
  }

  async get(ctx, objectId) {
    const owner = this.#context(ctx);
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
    const owner = this.#context(ctx);
    validateId(objectId);
    let bytes = 0;
    try {
      bytes = (await this.#store.get(owner.accountId, objectId)).length;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    const removed = await this.#store.remove(owner.accountId, objectId);
    if (removed) {
      await this.#usageStore.update(state => {
        state.usage[owner.accountId] = Math.max(0, (state.usage[owner.accountId] ?? 0) - bytes);
      });
      await this.#audit.append({
        actorRealm: 'user', actorId: owner.accountId, action: 'object.remove',
        targetType: 'object', targetId: objectId,
        detail: { deviceId: owner.deviceId, bytes },
      });
    }
    return removed;
  }

  async usage(ctx) {
    const owner = this.#context(ctx);
    return this.#usageStore.read(state => ({
      bytes: state.usage?.[owner.accountId] ?? 0,
      quotaBytes: this.#quotaBytes,
    }));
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
