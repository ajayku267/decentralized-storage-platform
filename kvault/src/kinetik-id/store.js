import { mkdir, open, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { randomHex, sha256Hex } from './crypto.js';

const MAX_STATE_BYTES = 16 * 1024 * 1024;

// Atomic JSON document store for identity metadata. Protected by a per-instance
// async mutex and bounded file permissions; no secrets or user ciphertext are stored here.
export class JsonStore {
  #file;
  #state;
  #queue = Promise.resolve();
  constructor(file, initial = { accounts: {}, admins: {}, devices: {}, challenges: {} }) {
    if (typeof file !== 'string' || !file.trim()) throw new TypeError('State file path required');
    this.#file = resolve(file);
    this.#state = structuredClone(initial);
  }
  get file() { return this.#file; }

  async #write(serialized) {
    if (Buffer.byteLength(serialized, 'utf8') > MAX_STATE_BYTES) throw new RangeError('Identity state size limit exceeded');
    await mkdir(dirname(this.#file), { recursive: true, mode: 0o700 });
    const temporary = this.#file + '.' + randomHex(8) + '.tmp';
    const handle = await open(temporary, 'wx', 0o600);
    try {
      await handle.writeFile(serialized + '\n');
      await handle.sync();
      await handle.close();
      await rename(temporary, this.#file);
    } catch (error) {
      await handle.close().catch(() => {});
      await unlink(temporary).catch(() => {});
      throw error;
    }
  }

  async load() {
    try {
      const raw = await readFile(this.#file, 'utf8');
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid identity state');
      this.#state = parsed;
    } catch (error) {
      if (error.code === 'ENOENT') {
        await this.#write(JSON.stringify(this.#state));
        return this.#state;
      }
      throw error;
    }
    return this.#state;
  }

  // Serialized read-modify-write. The mutator receives a clone; a thrown error
  // never reaches disk. Returns the mutator's return value.
  update(mutator) {
    const next = this.#queue.then(async () => {
      const draft = structuredClone(this.#state);
      const result = await mutator(draft);
      const serialized = JSON.stringify(draft);
      await this.#write(serialized);
      this.#state = draft;
      return result;
    });
    this.#queue = next.then(() => undefined, () => undefined);
    return next;
  }

  async read(fn) {
    return this.#queue.then(() => fn(structuredClone(this.#state)));
  }
}

export function digestEmail(email) {
  return sha256Hex(email);
}
