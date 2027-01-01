import { mkdir, open, link, readdir, rename, unlink } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { MAX_ENVELOPE_BYTES, validateEnvelope } from './envelope.js';
import { newId, validateId } from './identity.js';

// Local development adapter, NOT a network authentication or authorization boundary.
// The caller must derive accountId from an authenticated identity in a future API.
// Use only a trusted, OS-protected root directory; hostile local filesystem access is out of scope.
export class LocalObjectStore {
  #root;
  constructor(root) {
    if (typeof root !== 'string' || !root.trim()) throw new TypeError('Storage root required');
    this.#root = resolve(root);
  }
  get root() { return this.#root; }
  // Operational account namespaces present on disk (32-hex directory names only).
  async listAccountIds() {
    let entries;
    try {
      entries = await readdir(this.#root, { withFileTypes: true });
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
    return entries.filter(entry => entry.isDirectory() && /^[a-f0-9]{32}$/.test(entry.name))
      .map(entry => entry.name).sort();
  }
  #paths(accountId, objectId) {
    const dir = join(this.#root, validateId(accountId));
    return { dir, file: join(dir, validateId(objectId) + '.kv') };
  }
  async put(accountId, objectId, value) {
    const { dir, file } = this.#paths(accountId, objectId);
    const envelope = validateEnvelope(value);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const temp = join(dir, '.' + newId() + '.tmp');
    let handle;
    let ownsTemp = false;
    try {
      handle = await open(temp, 'wx', 0o600);
      ownsTemp = true;
      await handle.writeFile(envelope);
      await handle.sync();
      await handle.close();
      handle = undefined;
      // Same-directory hard link publishes the complete file atomically without overwriting.
      await link(temp, file);
      return { objectId, bytes: envelope.length };
    } finally {
      if (handle) await handle.close();
      if (ownsTemp) await unlink(temp).catch(error => { if (error.code !== 'ENOENT') throw error; });
    }
  }
  // Atomic in-place replacement for mutable control objects (e.g. the encrypted
  // Drive manifest). Immutable file versions continue to use put()/link().
  async replace(accountId, objectId, value) {
    const { dir, file } = this.#paths(accountId, objectId);
    const envelope = validateEnvelope(value);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const temp = join(dir, '.' + newId() + '.tmp');
    let handle;
    let ownsTemp = false;
    try {
      handle = await open(temp, 'wx', 0o600);
      ownsTemp = true;
      await handle.writeFile(envelope);
      await handle.sync();
      await handle.close();
      handle = undefined;
      await rename(temp, file);
      return { objectId, bytes: envelope.length };
    } finally {
      if (handle) await handle.close();
      if (ownsTemp) await unlink(temp).catch(error => { if (error.code !== 'ENOENT') throw error; });
    }
  }
  async get(accountId, objectId) {
    const { file } = this.#paths(accountId, objectId);
    const handle = await open(file, 'r');
    try {
      const stat = await handle.stat();
      if (!stat.isFile() || stat.size > MAX_ENVELOPE_BYTES) throw new RangeError('Invalid stored object size');
      // Bounded read: a changing/corrupt file cannot cause an unbounded allocation.
      const buffer = Buffer.allocUnsafe(stat.size);
      let offset = 0;
      while (offset < buffer.length) {
        const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
        if (bytesRead === 0) throw new Error('Stored object truncated during read');
        offset += bytesRead;
      }
      if ((await handle.stat()).size !== stat.size) throw new Error('Stored object changed during read');
      return validateEnvelope(buffer);
    } finally {
      await handle.close();
    }
  }
  // Authoritative inventory for quota accounting. Only published <32-hex>.kv
  // regular files inside the caller's namespace are counted; stray temp files,
  // symlinks and malformed names are ignored and never served.
  async list(accountId) {
    const dir = join(this.#root, validateId(accountId));
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
    const objects = [];
    for (const entry of entries) {
      if (!entry.isFile() || !/^[a-f0-9]{32}\.kv$/.test(entry.name)) continue;
      const objectId = entry.name.slice(0, -3);
      const stat = await open(join(dir, entry.name), 'r').then(async handle => {
        try {
          const info = await handle.stat();
          if (!info.isFile() || info.size > MAX_ENVELOPE_BYTES) {
            throw new RangeError('Invalid stored object size');
          }
          return info.size;
        } finally {
          await handle.close();
        }
      });
      objects.push({ objectId, bytes: stat });
    }
    return objects.sort((a, b) => a.objectId.localeCompare(b.objectId));
  }
  async remove(accountId, objectId) {
    const { file } = this.#paths(accountId, objectId);
    try {
      await unlink(file);
      return true;
    } catch (error) {
      if (error.code === 'ENOENT') return false;
      throw error;
    }
  }
  // Local crash recovery: remove abandoned write temp files from a crashed
  // put()/replace(). Only temp files older than maxAgeMs are touched so an
  // in-flight write in this process can never be deleted. Published objects
  // and accounting are never affected.
  async cleanupStaleTemps(accountId, maxAgeMs = 5 * 60 * 1000) {
    const dir = join(this.#root, validateId(accountId));
    if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0) throw new RangeError('Invalid temp age');
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (error) {
      if (error.code === 'ENOENT') return 0;
      throw error;
    }
    const cutoff = Date.now() - maxAgeMs;
    let removed = 0;
    for (const entry of entries) {
      if (!entry.isFile() || !/^\.[a-f0-9]{32}\.tmp$/.test(entry.name)) continue;
      const file = join(dir, entry.name);
      const info = await open(file, 'r').then(async handle => {
        try { return await handle.stat(); } finally { await handle.close(); }
      }).catch(error => { if (error.code === 'ENOENT') return null; throw error; });
      if (!info || info.mtimeMs > cutoff) continue;
      try {
        await unlink(file);
        removed++;
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
    return removed;
  }
}
