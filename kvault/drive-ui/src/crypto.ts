// Zero-knowledge browser cryptography matching kvault/src/envelope.js:
// KV01 | iv(12) | tag(16) | ciphertext, AAD = KINETIK/KVAULT/v1:<accountId>:<objectId>.
// Keys are generated and used only in the browser; the server never receives them.
const MAGIC = new Uint8Array([0x4b, 0x56, 0x30, 0x31]); // 'KV01'
const AAD_PREFIX = 'KINETIK/KVAULT/v1:';
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export type AadScope = { accountId: string; objectId: string };

// TypeScript 5.7+ models Uint8Array<ArrayBufferLike>; WebCrypto requires a
// BufferSource backed by ArrayBuffer. All buffers here are created locally.
const asSource = (value: Uint8Array): BufferSource => value as unknown as BufferSource;

function aad(scope: AadScope): Uint8Array {
  return encoder.encode(AAD_PREFIX + scope.accountId + ':' + scope.objectId);
}

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function fromBase64(text: string): Uint8Array {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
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

export function base32Decode(text: string): Uint8Array {
  if (!/^[A-Z2-7]{52}$/.test(text)) throw new Error('Recovery key must be 52 base32 characters');
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const char of text) {
    value = (value << 5) | BASE32.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

export function generateRawKey(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

export function randomHex(bytes = 16): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), b => b.toString(16).padStart(2, '0')).join('');
}

export async function importAesKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', asSource(raw), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

export async function seal(plaintext: Uint8Array, key: CryptoKey, scope: AadScope): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128, additionalData: asSource(aad(scope)) }, key, asSource(plaintext)
  ));
  const tag = cipher.subarray(cipher.length - 16);
  const body = cipher.subarray(0, cipher.length - 16);
  const out = new Uint8Array(4 + 12 + 16 + body.length);
  out.set(MAGIC, 0);
  out.set(iv, 4);
  out.set(tag, 16);
  out.set(body, 32);
  return out;
}

export async function unseal(envelope: Uint8Array, key: CryptoKey, scope: AadScope): Promise<Uint8Array> {
  if (envelope.length < 32 ||
      envelope[0] !== MAGIC[0] || envelope[1] !== MAGIC[1] ||
      envelope[2] !== MAGIC[2] || envelope[3] !== MAGIC[3]) {
    throw new Error('Invalid encrypted envelope');
  }
  const iv = envelope.subarray(4, 16);
  const tag = envelope.subarray(16, 32);
  const body = envelope.subarray(32);
  const combined = new Uint8Array(body.length + 16);
  combined.set(body, 0);
  combined.set(tag, body.length);
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: asSource(iv), tagLength: 128, additionalData: asSource(aad(scope)) }, key, asSource(combined)
  );
  return new Uint8Array(plain);
}

export async function deriveKekFromRecoveryKey(recoveryKey: string): Promise<CryptoKey> {
  const raw = base32Decode(recoveryKey.trim().toUpperCase());
  // Match Node deriveKekFromRecoveryKey: SHA-256(AAD_PREFIX + 'kek:' || raw32).
  const prefix = encoder.encode(AAD_PREFIX + 'kek:');
  const combined = new Uint8Array(prefix.length + raw.length);
  combined.set(prefix, 0);
  combined.set(raw, prefix.length);
  const kekRaw = new Uint8Array(await crypto.subtle.digest('SHA-256', asSource(combined)));
  return importAesKey(kekRaw);
}

export async function deriveKekFromPassphrase(passphrase: string, salt: Uint8Array, iterations = 310_000): Promise<CryptoKey> {
  if (passphrase.length < 14) throw new Error('Passphrase must be at least 14 characters');
  const base = await crypto.subtle.importKey('raw', asSource(encoder.encode(passphrase)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: asSource(salt), iterations, hash: 'SHA-256' }, base, 256
  );
  return importAesKey(new Uint8Array(bits));
}

export async function wrapMasterKey(masterKeyRaw: Uint8Array, kek: CryptoKey, scope: AadScope): Promise<Uint8Array> {
  return seal(masterKeyRaw, kek, scope);
}

export async function unwrapMasterKey(envelope: Uint8Array, kek: CryptoKey, scope: AadScope): Promise<Uint8Array> {
  const key = await unseal(envelope, kek, scope);
  if (key.length !== 32) throw new Error('Invalid wrapped master key');
  return key;
}

export async function encryptField(value: string, key: CryptoKey, scope: AadScope, field: string): Promise<string> {
  const payload = encoder.encode(JSON.stringify({ field, value }));
  return toBase64(await seal(payload, key, scope));
}

export async function decryptField(encoded: string, key: CryptoKey, scope: AadScope, field: string): Promise<string> {
  const plain = decoder.decode(await unseal(fromBase64(encoded), key, scope));
  const parsed: unknown = JSON.parse(plain);
  if (!parsed || typeof parsed !== 'object' || (parsed as { field?: unknown }).field !== field ||
      typeof (parsed as { value?: unknown }).value !== 'string') {
    throw new Error('Encrypted field scope mismatch');
  }
  return (parsed as { value: string }).value;
}
