import { newId, validateId } from '../identity.js';
import { Errors } from './errors.js';

const MAX_ACTIVE_DEVICES = 10;

function sanitizeDevice(device) {
  return Object.freeze({
    deviceId: device.deviceId,
    accountId: device.accountId,
    label: device.label,
    userAgent: device.userAgent,
    createdAt: device.createdAt,
    lastSeenAt: device.lastSeenAt,
    revokedAt: device.revokedAt,
  });
}

export class DeviceRegistry {
  #store;
  #audit;
  #now;
  constructor({ store, audit, now = Date.now }) {
    if (!store || !audit || typeof now !== 'function') throw new TypeError('Device registry dependencies required');
    this.#store = store;
    this.#audit = audit;
    this.#now = now;
  }

  async register(accountId, { label, userAgent = null } = {}) {
    validateId(accountId);
    if (label !== undefined && label !== null && (typeof label !== 'string' || label.length > 128)) {
      throw Errors.invalidInput('Invalid device label');
    }
    if (userAgent !== null && (typeof userAgent !== 'string' || userAgent.length > 256)) userAgent = null;
    const now = this.#now();
    const deviceId = newId();
    await this.#store.update(state => {
      const active = Object.values(state.devices).filter(d => d.accountId === accountId && !d.revokedAt);
      if (active.length >= MAX_ACTIVE_DEVICES) throw Errors.conflict('Device limit reached');
      state.devices[deviceId] = {
        deviceId,
        accountId,
        label: label || 'Unnamed device',
        userAgent,
        createdAt: now,
        lastSeenAt: now,
        revokedAt: null,
      };
    });
    await this.#audit.append({
      actorRealm: 'user', actorId: accountId, action: 'device.enrolled',
      targetType: 'device', targetId: deviceId,
    });
    return sanitizeDevice(await this.#get(deviceId));
  }

  async #get(deviceId) {
    return this.#store.read(state => {
      const device = state.devices[deviceId];
      if (!device) throw Errors.notFound('Device not found');
      return device;
    });
  }

  async assertActive(accountId, deviceId) {
    validateId(accountId);
    validateId(deviceId);
    return this.#store.read(state => {
      const device = state.devices[deviceId];
      if (!device || device.accountId !== accountId || device.revokedAt) throw Errors.forbidden('Unrecognized or revoked device');
      return sanitizeDevice(device);
    });
  }

  async touch(accountId, deviceId) {
    return this.#store.update(state => {
      const device = state.devices[deviceId];
      if (!device || device.accountId !== accountId || device.revokedAt) return false;
      device.lastSeenAt = this.#now();
      return true;
    });
  }

  async list(accountId) {
    validateId(accountId);
    return this.#store.read(state =>
      Object.values(state.devices).filter(d => d.accountId === accountId).map(sanitizeDevice)
    );
  }

  // Control-plane inventory only: sanitized operational metadata across tenants.
  async listAll() {
    return this.#store.read(state => Object.values(state.devices).map(sanitizeDevice));
  }

  async find(accountId, deviceId) {
    validateId(accountId);
    validateId(deviceId);
    return this.#store.read(state => {
      const device = state.devices[deviceId];
      if (!device || device.accountId !== accountId) throw Errors.notFound('Device not found');
      return sanitizeDevice(device);
    });
  }

  async revoke(accountId, deviceId, actor = 'user') {
    validateId(accountId);
    validateId(deviceId);
    const { actorRealm, actorId } = typeof actor === 'string'
      ? { actorRealm: actor, actorId: actor === 'user' ? accountId : null }
      : { actorRealm: actor?.realm ?? 'user', actorId: actor?.actorId ?? accountId };
    const revokedAt = await this.#store.update(state => {
      const device = state.devices[deviceId];
      if (!device || device.accountId !== accountId) return null;
      if (device.revokedAt) return device.revokedAt;
      device.revokedAt = this.#now();
      return device.revokedAt;
    });
    if (revokedAt) {
      await this.#audit.append({
        actorRealm, actorId, action: 'device.revoked',
        targetType: 'device', targetId: deviceId,
      });
    }
    return Boolean(revokedAt);
  }

  async revokeAll(accountId, actor = 'system') {
    validateId(accountId);
    const { actorRealm, actorId } = typeof actor === 'string'
      ? { actorRealm: actor, actorId: actor === 'user' ? accountId : null }
      : { actorRealm: actor?.realm ?? 'system', actorId: actor?.actorId ?? null };
    const revoked = await this.#store.update(state => {
      const now = this.#now();
      const ids = [];
      for (const device of Object.values(state.devices)) {
        if (device.accountId === accountId && !device.revokedAt) {
          device.revokedAt = now;
          ids.push(device.deviceId);
        }
      }
      return ids;
    });
    for (const deviceId of revoked) {
      await this.#audit.append({
        actorRealm, actorId, action: 'device.revoked',
        targetType: 'device', targetId: deviceId,
      });
    }
    return revoked;
  }
}
