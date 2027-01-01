import { appendFile, mkdir, open, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { sha256Hex } from './crypto.js';

const MAX_DETAIL_BYTES = 512;
const GENESIS = '0'.repeat(64);
const REDACTED = /(token|password|secret|code|key|plaintext|envelope|authorization|cookie)/i;

function cleanDetail(detail) {
  if (detail === undefined) return {};
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) throw new TypeError('Audit detail must be an object');
  const out = {};
  for (const [key, value] of Object.entries(detail).sort(([a], [b]) => a.localeCompare(b))) {
    if (REDACTED.test(key)) throw new TypeError('Sensitive field must not be audited: ' + key);
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      out[key] = typeof value === 'string' ? value.slice(0, 128) : value;
    } else if (value === null) {
      out[key] = null;
    } else {
      throw new TypeError('Unsupported audit detail value');
    }
  }
  if (Buffer.byteLength(JSON.stringify(out), 'utf8') > MAX_DETAIL_BYTES) throw new RangeError('Audit detail too large');
  return out;
}

function canonical(record) {
  return JSON.stringify({
    seq: record.seq,
    ts: record.ts,
    prevHash: record.prevHash,
    actorRealm: record.actorRealm,
    actorId: record.actorId,
    action: record.action,
    targetType: record.targetType,
    targetId: record.targetId,
    outcome: record.outcome,
    detail: record.detail,
  });
}

function hashRecord(record) {
  return sha256Hex(record.prevHash + '\n' + canonical(record));
}

// Append-only, tamper-evident operational audit log. Never records credentials,
// tokens, secrets, recovery codes, MFA secrets, or user file content.
export class AuditLog {
  #file;
  #lastHash = GENESIS;
  #seq = 0;
  #queue = Promise.resolve();
  constructor(file) {
    if (typeof file !== 'string' || !file.trim()) throw new TypeError('Audit log path required');
    this.#file = resolve(file);
  }
  get file() { return this.#file; }

  async load() {
    try {
      const raw = await readFile(this.#file, 'utf8');
      const lines = raw.split('\n').filter(Boolean);
      for (const line of lines) {
        const record = JSON.parse(line);
        if (record.hash !== hashRecord(record)) throw new Error('Audit chain integrity failure');
        this.#seq = record.seq;
        this.#lastHash = record.hash;
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      await mkdir(dirname(this.#file), { recursive: true, mode: 0o700 });
      const handle = await open(this.#file, 'a', 0o600);
      await handle.close();
    }
    return this;
  }

  append(event) {
    const next = this.#queue.then(async () => {
      const record = Object.freeze({
        seq: this.#seq + 1,
        ts: event.ts ?? Date.now(),
        prevHash: this.#lastHash,
        actorRealm: event.actorRealm ?? 'system',
        actorId: event.actorId ?? null,
        action: String(event.action ?? ''),
        targetType: event.targetType ?? null,
        targetId: event.targetId ?? null,
        outcome: event.outcome ?? 'ok',
        detail: cleanDetail(event.detail),
      });
      if (!Number.isSafeInteger(record.ts) || record.ts < 0 || !record.action || record.action.length > 64) {
        throw new TypeError('Invalid audit event');
      }
      const sealed = { ...record, hash: hashRecord(record) };
      await appendFile(this.#file, JSON.stringify(sealed) + '\n', { mode: 0o600 });
      this.#seq = record.seq;
      this.#lastHash = sealed.hash;
      return Object.freeze(sealed);
    });
    this.#queue = next.then(() => undefined, () => undefined);
    return next;
  }

  async verify() {
    const raw = await readFile(this.#file, 'utf8');
    const lines = raw.split('\n').filter(Boolean);
    let previous = GENESIS;
    for (let i = 0; i < lines.length; i++) {
      const record = JSON.parse(lines[i]);
      if (record.seq !== i + 1 || record.prevHash !== previous || record.hash !== hashRecord(record)) {
        return { valid: false, entries: i };
      }
      previous = record.hash;
    }
    return { valid: true, entries: lines.length };
  }

  async read({ limit = 100 } = {}) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) throw new RangeError('Invalid audit limit');
    const raw = await readFile(this.#file, 'utf8');
    return raw.split('\n').filter(Boolean).slice(-limit).map(line => JSON.parse(line));
  }
}
