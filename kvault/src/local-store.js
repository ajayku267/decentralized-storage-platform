import { mkdir, open, link, unlink } from 'node:fs/promises';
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
}
