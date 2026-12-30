import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { validateId } from './identity.js';

// Versioned authenticated binary envelope: magic | 12-byte nonce | 16-byte tag | ciphertext.
// Plaintext metadata (including names) belongs inside the payload, never in a storage path.
const MAGIC = Buffer.from('KV01');
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = MAGIC.length + IV_BYTES + TAG_BYTES;
export const MAX_PLAINTEXT_BYTES = 8 * 1024 * 1024;
export const MAX_ENVELOPE_BYTES = MAX_PLAINTEXT_BYTES + HEADER_BYTES;

function bytes(value, label) {
  if (!(value instanceof Uint8Array)) throw new TypeError(label + ' must be bytes');
  return Buffer.from(value);
}
function keyBytes(key) {
  const copy = bytes(key, 'Key');
  if (copy.length !== 32) throw new TypeError('Key must be 32 bytes');
  return copy;
}
function aad(accountId, objectId) {
  return Buffer.from('KINETIK/KVAULT/v1:' + validateId(accountId) + ':' + validateId(objectId), 'ascii');
}
export function validateEnvelope(value) {
  if (!(value instanceof Uint8Array) || value.byteLength < HEADER_BYTES || value.byteLength > MAX_ENVELOPE_BYTES) {
    throw new RangeError('Invalid encrypted envelope size');
  }
  const envelope = Buffer.from(value);
  if (!envelope.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('Unsupported envelope format');
  return envelope;
}
export function generateKey() {
  return randomBytes(32);
}
export function seal(plaintext, key, { accountId, objectId }) {
  if (!(plaintext instanceof Uint8Array) || plaintext.byteLength > MAX_PLAINTEXT_BYTES) {
    throw new RangeError('Payload must be bytes within the local prototype size limit');
  }
  const secret = keyBytes(key);
  try {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', secret, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(aad(accountId, objectId));
    const ciphertext = Buffer.concat([cipher.update(bytes(plaintext, 'Payload')), cipher.final()]);
    return Buffer.concat([MAGIC, iv, cipher.getAuthTag(), ciphertext]);
  } finally {
    secret.fill(0);
  }
}
export function unseal(value, key, { accountId, objectId }) {
  const envelope = validateEnvelope(value);
  const secret = keyBytes(key);
  try {
    const iv = envelope.subarray(MAGIC.length, MAGIC.length + IV_BYTES);
    const tag = envelope.subarray(MAGIC.length + IV_BYTES, HEADER_BYTES);
    const decipher = createDecipheriv('aes-256-gcm', secret, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(aad(accountId, objectId));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(envelope.subarray(HEADER_BYTES)), decipher.final()]);
  } finally {
    secret.fill(0);
  }
}
