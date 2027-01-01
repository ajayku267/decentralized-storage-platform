import { createHash } from 'node:crypto';
import { newId, validateId } from '../identity.js';
import { Errors } from '../kinetik-id/errors.js';
import { validateEnvelope } from '../envelope.js';

const OBJECT_KINDS = new Set(['file_version', 'key_slot', 'manifest']);
const MIN_QUOTA_BYTES = 256;
const MAX_QUOTA_BYTES = 1024 * 1024 * 1024;

// Deterministic per-account control object for the encrypted Drive manifest.
// The ID is public metadata; its contents are a user-key-encrypted KV01 envelope.
export function manifestObjectId(accountId) {
  return createHash('sha256')
    .update('KINETIK/KVAULT/v1:drive-manifest:' + validateId(accountId))
    .digest('hex').slice(0, 32);
}

// Zero-knowledge Drive service. It stores opaque KV01 envelopes through the
// session-verifying StorageGateway. The ledger contains only operational
// metadata (object IDs, kinds, versions and quotas): never file names, MIME
// types, plaintext, passwords, master keys or recovery keys.
export class DriveService {
  #gateway;
  #sessions;
  #store;
  #audit;
  #now;
  #defaultQuotaBytes;
  #queues = new Map();
  constructor({ gateway, sessions, store, audit, now = Date.now, defaultQuotaBytes = 64 * 1024 * 1024 }) {
    if (!gateway || !sessions || !store || !audit) throw new TypeError('Drive service dependencies required');
    if (!Number.isSafeInteger(defaultQuotaBytes) || defaultQuotaBytes < MIN_QUOTA_BYTES || defaultQuotaBytes > MAX_QUOTA_BYTES) {
      throw new RangeError('Invalid default quota');
    }
    this.#gateway = gateway;
    this.#sessions = sessions;
    this.#store = store;
    this.#audit = audit;
    this.#now = now;
    this.#defaultQuotaBytes = defaultQuotaBytes;
  }

  get defaultQuotaBytes() { return this.#defaultQuotaBytes; }

  // Every public operation derives the account from a live, verified user session.
  async #account(ctx) {
    if (!ctx || ctx.realm !== 'user') throw Errors.forbidden('Drive requires a verified user session');
    const verified = await this.#sessions.verifyContext(ctx, { realm: 'user' });
    validateId(verified.accountId);
    return verified.accountId;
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

  #envelope(value) {
    try {
      return validateEnvelope(value);
    } catch {
      throw Errors.invalidInput('Invalid encrypted envelope');
    }
  }

  async #quotaFor(accountId) {
    const requested = await this.#store.read(state => state.quotas?.[accountId] ?? this.#defaultQuotaBytes);
    return Math.min(this.#gateway.quotaBytes, requested);
  }

  // Gateway enforces the system-wide ceiling; Drive additionally enforces the
  // per-account operational quota (which an administrator may lower) using the
  // same authoritative byte listing.
  async #assertQuota(ctx, accountId, incomingBytes, replacingObjectId = null) {
    const quotaBytes = await this.#quotaFor(accountId);
    const usage = await this.#gateway.usage(ctx);
    const existing = replacingObjectId
      ? await this.#store.read(state => state.objects?.[accountId]?.[replacingObjectId] ?? null)
      : null;
    let previousBytes = 0;
    if (existing && replacingObjectId) {
      try {
        previousBytes = (await this.#gateway.get(ctx, replacingObjectId)).length;
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
    if (usage.bytes - previousBytes + incomingBytes > quotaBytes) {
      throw Object.assign(new Error('Storage quota exceeded'), { code: 'QUOTA_EXCEEDED', status: 413 });
    }
  }

  async state(ctx) {
    const accountId = await this.#account(ctx);
    const usage = await this.#gateway.usage(ctx);
    const meta = await this.#store.read(state => ({
      manifestVersion: state.versions?.[accountId] ?? 0,
      keySlots: state.keySlots?.[accountId] ?? [],
      objects: Object.keys(state.objects?.[accountId] ?? {}).length,
    }));
    const quotaBytes = await this.#quotaFor(accountId);
    return {
      manifestObjectId: manifestObjectId(accountId),
      manifestVersion: meta.manifestVersion,
      keySlots: meta.keySlots,
      objects: meta.objects,
      quotaBytes,
      usageBytes: usage.bytes,
      availableBytes: Math.max(0, quotaBytes - usage.bytes),
    };
  }

  async getManifest(ctx) {
    const accountId = await this.#account(ctx);
    try {
      return await this.#gateway.get(ctx, manifestObjectId(accountId));
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
  }

  async putManifest(ctx, envelope, expectedVersion) {
    const accountId = await this.#account(ctx);
    this.#envelope(envelope);
    if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 0) {
      throw Errors.invalidInput('Invalid manifest version');
    }
    return this.#serialize(accountId, async () => {
      const current = await this.#store.read(state => state.versions?.[accountId] ?? 0);
      if (current !== expectedVersion) throw Errors.conflict('Manifest version conflict');
      await this.#assertQuota(ctx, accountId, envelope.length, manifestObjectId(accountId));
      const result = await this.#gateway.replace(ctx, manifestObjectId(accountId), envelope);
      const version = expectedVersion + 1;
      await this.#store.update(state => {
        state.versions ??= {};
        state.versions[accountId] = version;
        state.objects ??= {};
        state.objects[accountId] ??= {};
        state.objects[accountId][manifestObjectId(accountId)] = { kind: 'manifest', createdAt: this.#now() };
      });
      await this.#audit.append({
        actorRealm: 'user', actorId: accountId, action: 'drive.manifest_updated',
        targetType: 'drive_manifest', targetId: manifestObjectId(accountId),
        detail: { version, bytes: result.bytes },
      });
      return { manifestVersion: version, objectId: manifestObjectId(accountId), bytes: result.bytes };
    });
  }

  async listKeySlots(ctx) {
    const accountId = await this.#account(ctx);
    return this.#store.read(state => state.keySlots?.[accountId] ?? []);
  }

  async createKeySlot(ctx, envelope, { label = 'recovery-key', slotId = newId() } = {}) {
    const accountId = await this.#account(ctx);
    this.#envelope(envelope);
    validateId(slotId);
    if (slotId === manifestObjectId(accountId)) throw Errors.invalidInput('Reserved object ID');
    if (typeof label !== 'string' || label.length > 64) throw Errors.invalidInput('Invalid key slot label');
    return this.#serialize(accountId, async () => {
      const collision = await this.#store.read(state => Boolean(state.objects?.[accountId]?.[slotId]));
      if (collision) throw Errors.conflict('Object ID already in use');
      await this.#assertQuota(ctx, accountId, envelope.length);
      const result = await this.#gateway.put(ctx, slotId, envelope);
      const entry = Object.freeze({ slotId, objectId: slotId, label, createdAt: this.#now() });
      await this.#store.update(state => {
        state.keySlots ??= {};
        state.keySlots[accountId] = [...(state.keySlots[accountId] ?? []), entry];
        state.objects ??= {};
        state.objects[accountId] ??= {};
        state.objects[accountId][slotId] = { kind: 'key_slot', createdAt: this.#now() };
      });
      await this.#audit.append({
        actorRealm: 'user', actorId: accountId, action: 'drive.key_slot_added',
        targetType: 'key_slot', targetId: slotId,
      });
      return { ...entry, bytes: result.bytes };
    });
  }

  async getKeySlot(ctx, slotId) {
    const accountId = await this.#account(ctx);
    validateId(slotId);
    const entry = await this.#store.read(state =>
      (state.keySlots?.[accountId] ?? []).find(s => s.slotId === slotId) ?? null
    );
    if (!entry) throw Errors.notFound('Key slot not found');
    return this.#gateway.get(ctx, entry.objectId);
  }

  async deleteKeySlot(ctx, slotId) {
    const accountId = await this.#account(ctx);
    validateId(slotId);
    return this.#serialize(accountId, async () => {
      const entry = await this.#store.read(state =>
        (state.keySlots?.[accountId] ?? []).find(s => s.slotId === slotId) ?? null
      );
      if (!entry) throw Errors.notFound('Key slot not found');
      await this.#gateway.remove(ctx, entry.objectId);
      await this.#store.update(state => {
        state.keySlots[accountId] = (state.keySlots[accountId] ?? []).filter(s => s.slotId !== slotId);
        if (state.objects?.[accountId]) delete state.objects[accountId][entry.objectId];
      });
      await this.#audit.append({
        actorRealm: 'user', actorId: accountId, action: 'drive.key_slot_removed',
        targetType: 'key_slot', targetId: slotId,
      });
      return true;
    });
  }

  // The client chooses objectId before sealing so AES-GCM AAD binds the exact
  // ID that will be used for storage; the server only validates its shape.
  async uploadObject(ctx, envelope, { kind = 'file_version', objectId = newId() } = {}) {
    const accountId = await this.#account(ctx);
    this.#envelope(envelope);
    validateId(objectId);
    if (!OBJECT_KINDS.has(kind) || kind === 'manifest') throw Errors.invalidInput('Invalid object kind');
    return this.#serialize(accountId, async () => {
      if (objectId === manifestObjectId(accountId)) throw Errors.invalidInput('Reserved object ID');
      await this.#assertQuota(ctx, accountId, envelope.length);
      const result = await this.#gateway.put(ctx, objectId, envelope);
      await this.#store.update(state => {
        state.objects ??= {};
        state.objects[accountId] ??= {};
        state.objects[accountId][objectId] = { kind, createdAt: this.#now() };
      });
      await this.#audit.append({
        actorRealm: 'user', actorId: accountId, action: 'drive.object_uploaded',
        targetType: kind, targetId: objectId, detail: { bytes: result.bytes },
      });
      return { objectId, bytes: result.bytes };
    });
  }

  // Generic file-version routes never expose key slots or the control manifest.
  async #assertOwnedObject(accountId, objectId) {
    validateId(objectId);
    const entry = await this.#store.read(state => state.objects?.[accountId]?.[objectId] ?? null);
    if (!entry || entry.kind !== 'file_version') throw Errors.notFound('Drive object not found');
    return entry;
  }

  async downloadObject(ctx, objectId) {
    const accountId = await this.#account(ctx);
    await this.#assertOwnedObject(accountId, objectId);
    const envelope = await this.#gateway.get(ctx, objectId);
    await this.#audit.append({
      actorRealm: 'user', actorId: accountId, action: 'drive.object_downloaded',
      targetType: 'object', targetId: objectId, detail: { bytes: envelope.length },
    });
    return envelope;
  }

  async deleteObject(ctx, objectId) {
    const accountId = await this.#account(ctx);
    return this.#serialize(accountId, async () => {
      await this.#assertOwnedObject(accountId, objectId);
      const removed = await this.#gateway.remove(ctx, objectId);
      if (removed) {
        await this.#store.update(state => {
          if (state.objects?.[accountId]) delete state.objects[accountId][objectId];
        });
        await this.#audit.append({
          actorRealm: 'user', actorId: accountId, action: 'drive.object_deleted',
          targetType: 'object', targetId: objectId,
        });
      }
      return removed;
    });
  }

  // Control-plane inspection (admin-only, no user session, no ciphertext).
  // Reports opaque object IDs and counts only: never names, plaintext or keys.
  async inspectAccount(accountId) {
    validateId(accountId);
    const inspected = await this.#gateway.inspectAccount(accountId);
    const manifestId = manifestObjectId(accountId);
    const published = new Set(inspected.objects.map(object => object.objectId));
    const meta = await this.#store.read(state => ({
      manifestVersion: state.versions?.[accountId] ?? 0,
      keySlots: (state.keySlots?.[accountId] ?? []).filter(slot => published.has(slot.objectId)).length,
      entries: Object.entries(state.objects?.[accountId] ?? {}),
    }));
    const kinds = { file_version: 0, key_slot: 0, manifest: 0, unmanaged: 0 };
    for (const [objectId, entry] of meta.entries) {
      if (!published.has(objectId)) continue;
      if (entry?.kind in kinds) kinds[entry.kind]++;
      else kinds.unmanaged++;
    }
    for (const objectId of published) {
      if (meta.entries.some(([id]) => id === objectId)) continue;
      kinds[objectId === manifestId ? 'manifest' : 'unmanaged']++;
    }
    const quotaBytes = await this.#quotaFor(accountId);
    return {
      accountId,
      quotaBytes,
      usageBytes: inspected.bytes,
      objectCount: inspected.objects.length,
      objectKinds: kinds,
      manifestVersion: meta.manifestVersion,
      manifestPresent: published.has(manifestId),
      keySlotCount: meta.keySlots,
    };
  }

  // Local crash recovery for Drive control metadata: published .kv files are
  // authoritative. Repairs ledger entries lost or orphaned by an interrupted
  // write after the atomic object file was committed (or rolled back).
  async reconcileMetadata(accountIds = []) {
    let accounts = 0;
    let repairedEntries = 0;
    for (const accountId of new Set(accountIds)) {
      validateId(accountId);
      await this.#serialize(accountId, async () => {
        const inspected = await this.#gateway.inspectAccount(accountId);
        const published = new Set(inspected.objects.map(object => object.objectId));
        const manifestId = manifestObjectId(accountId);
        const now = this.#now();
        const repairs = await this.#store.update(state => {
          let repairs = 0;
          const objects = state.objects?.[accountId] ?? {};
          for (const objectId of Object.keys(objects)) {
            if (!published.has(objectId)) { delete objects[objectId]; repairs++; }
          }
          for (const objectId of published) {
            if (!objects[objectId]) {
              objects[objectId] = { kind: objectId === manifestId ? 'manifest' : 'unmanaged', createdAt: now };
              repairs++;
            }
          }
          if (published.has(manifestId) && (state.versions?.[accountId] ?? 0) === 0) {
            state.versions ??= {};
            state.versions[accountId] = 1;
            repairs++;
          } else if (!published.has(manifestId) && (state.versions?.[accountId] ?? 0) > 0) {
            state.versions[accountId] = 0;
            repairs++;
          }
          if (state.keySlots?.[accountId]) {
            const before = state.keySlots[accountId].length;
            state.keySlots[accountId] = state.keySlots[accountId].filter(slot => published.has(slot.objectId));
            repairs += before - state.keySlots[accountId].length;
          }
          if (repairs > 0) {
            state.objects ??= {};
            state.objects[accountId] = objects;
          }
          return repairs;
        });
        if (repairs > 0) {
          await this.#audit.append({
            actorRealm: 'system', actorId: null, action: 'drive.metadata_reconciled',
            targetType: 'account', targetId: accountId, detail: { repairs },
          });
        }
        accounts++;
        repairedEntries += repairs;
      });
    }
    return { accounts, repairedEntries };
  }

  // Operational metadata only: an administrator may adjust a tenant's byte
  // ceiling but can never read, decrypt or issue sessions for user objects.
  async setQuota(accountId, quotaBytes, actor) {
    validateId(accountId);
    const ceiling = Math.min(MAX_QUOTA_BYTES, this.#gateway.quotaBytes);
    if (!Number.isSafeInteger(quotaBytes) || quotaBytes < MIN_QUOTA_BYTES || quotaBytes > ceiling) {
      throw Errors.invalidInput('Invalid quota bytes');
    }
    await this.#store.update(state => {
      state.quotas ??= {};
      state.quotas[accountId] = quotaBytes;
    });
    await this.#audit.append({
      actorRealm: 'admin', actorId: actor?.accountId ?? null, action: 'drive.quota_updated',
      targetType: 'account', targetId: accountId, detail: { quotaBytes },
    });
    return { accountId, quotaBytes };
  }
}
