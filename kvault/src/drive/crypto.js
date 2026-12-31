import { createHash, webcrypto } from 'node:crypto';
import { generateKey, seal, unseal, validateEnvelope } from '../envelope.js';

// Zero-knowledge Drive cryptography. All keys are generated and held by the
// user (browser/client). The server only ever receives opaque KV01 envelopes
// and never sees master keys, recovery keys, passwords, names or plaintext.
export const ENVELOPE_MAGIC = Buffer.from('KV01');
const AAD_PREFIX = 'KINETIK/KVAULT/v1:';
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(bytes) {
  let bits = 0, value = 0, output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32[(value << (5 - bits)) & 31];
  return output;
}

export function base32Decode(text) {
  if (typeof text !== 'string' || !/^[A-Z2-7]{32,104}$/.test(text)) {
    throw new TypeError('Invalid base32 key');
  }
  let bits = 0, value = 0;
  const output = [];
  for (const char of text) {
    value = (value << 5) | BASE32.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}

export function generateMasterKey() {
  return generateKey();
}

export function generateRecoveryKey() {
  return base32Encode(generateKey());
}

// A recovery key (or user-chosen high-entropy passphrase) is never sent to the
// server; the KEK is derived locally and used only to wrap/unwrap the master key.
export function deriveKekFromRecoveryKey(recoveryKey) {
  const raw = base32Decode(recoveryKey);
  return createHash('sha256').update(AAD_PREFIX + 'kek:').update(raw).digest();
}

export async function deriveKekFromPassphrase(passphrase, salt, iterations = 310_000) {
  if (typeof passphrase !== 'string' || passphrase.length < 14 || passphrase.length > 256) {
    throw new RangeError('Passphrase must be 14-256 characters');
  }
  if (!(salt instanceof Uint8Array) || salt.byteLength < 16 || salt.byteLength > 64) {
    throw new RangeError('Invalid salt');
  }
  if (!Number.isSafeInteger(iterations) || iterations < 100_000 || iterations > 1_000_000) {
    throw new RangeError('Invalid iteration count');
  }
  const imported = await webcrypto.subtle.importKey('raw', Buffer.from(passphrase, 'utf8'), 'PBKDF2', false, ['deriveBits']);
  const bits = await webcrypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, imported, 256
  );
  return Buffer.from(bits);
}

export function wrapMasterKey(masterKey, kek, { accountId, slotId }) {
  return seal(Buffer.from(masterKey), kek, { accountId, objectId: slotId });
}

export function unwrapMasterKey(envelope, kek, { accountId, slotId }) {
  const key = unseal(envelope, kek, { accountId, objectId: slotId });
  if (key.length !== 32) throw new Error('Invalid unwrapped master key');
  return key;
}

export function encryptNodeField(value, masterKey, { accountId, objectId, field }) {
  if (typeof value !== 'string' || value.length > 512) throw new RangeError('Invalid encrypted field');
  const payload = Buffer.from(JSON.stringify({ field, value }), 'utf8');
  return seal(payload, masterKey, { accountId, objectId }).toString('base64');
}

export function decryptNodeField(encoded, masterKey, { accountId, objectId, field }) {
  if (typeof encoded !== 'string' || encoded.length > 2048) throw new TypeError('Invalid encrypted field');
  const payload = unseal(Buffer.from(encoded, 'base64'), masterKey, { accountId, objectId });
  let parsed;
  try { parsed = JSON.parse(payload.toString('utf8')); } catch { throw new Error('Invalid encrypted field payload'); }
  if (!parsed || parsed.field !== field || typeof parsed.value !== 'string') {
    throw new Error('Encrypted field scope mismatch');
  }
  return parsed.value;
}

export function encryptManifest(manifest, masterKey, { accountId, objectId }) {
  return seal(Buffer.from(JSON.stringify(manifest), 'utf8'), masterKey, { accountId, objectId });
}

export function decryptManifest(envelope, masterKey, { accountId, objectId }) {
  const payload = unseal(validateEnvelope(envelope), masterKey, { accountId, objectId });
  let parsed;
  try { parsed = JSON.parse(payload.toString('utf8')); } catch { throw new Error('Invalid manifest payload'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid manifest payload');
  return parsed;
}

// Browser-compatible WebCrypto implementation of the KV01 envelope format:
// KV01 | 12-byte IV | 16-byte GCM tag | ciphertext, AAD = prefix:accountId:objectId.
// Used by the React Drive dashboard and verified against Node seal/unseal in tests.
export async function webcryptoSeal(plaintext, key, { accountId, objectId }) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(AAD_PREFIX + accountId + ':' + objectId);
  const cipher = await webcrypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128, additionalData: aad },
    key, plaintext
  );
  const bytes = new Uint8Array(cipher);
  const tag = bytes.subarray(bytes.length - 16);
  const ciphertext = bytes.subarray(0, bytes.length - 16);
  const out = new Uint8Array(ENVELOPE_MAGIC.length + 12 + 16 + ciphertext.length);
  out.set(ENVELOPE_MAGIC, 0);
  out.set(iv, 4);
  out.set(tag, 16);
  out.set(ciphertext, 32);
  return Buffer.from(out);
}

export async function webcryptoUnseal(envelope, key, { accountId, objectId }) {
  const bytes = validateEnvelope(envelope);
  const iv = bytes.subarray(4, 16);
  const tag = bytes.subarray(16, 32);
  const ciphertext = bytes.subarray(32);
  const combined = new Uint8Array(ciphertext.length + 16);
  combined.set(ciphertext, 0);
  combined.set(tag, ciphertext.length);
  const aad = new TextEncoder().encode(AAD_PREFIX + accountId + ':' + objectId);
  const plain = await webcrypto.subtle.decrypt(
    { name: 'AES-GCM', iv, tagLength: 128, additionalData: aad },
    key, combined
  );
  return Buffer.from(plain);
}

export async function webcryptoImportKey(rawKey) {
  return webcrypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}
