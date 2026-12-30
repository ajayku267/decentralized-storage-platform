import { newId, validateId } from '../identity.js';
import { Errors } from './errors.js';

const MAX_ACTIVE_DEVICES = 10;

function sanitizeDevice(device) {
  return Object.freeze({
    deviceId: device.deviceId,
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

  async revoke(accountId, deviceId, actorRealm = 'user', actorId = accountId) {
    validateId(accountId);
    validateId(deviceId);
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

  async revokeAll(accountId, actorRealm = 'system', actorId = null) {
    validateId(accountId);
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
