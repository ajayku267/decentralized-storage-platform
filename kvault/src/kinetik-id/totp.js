import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

// RFC 4648 base32 (uppercase, no padding) and RFC 6238 TOTP.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const DEFAULT_STEP_SECONDS = 30;
const DEFAULT_DIGITS = 6;
const DEFAULT_WINDOW = 1;
const DEFAULT_ALGORITHM = 'sha1';
const SUPPORTED_ALGORITHMS = new Set(['sha1', 'sha256', 'sha512']);

export function base32Encode(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('Bytes required');
  let bits = 0, value = 0, output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function base32Decode(text) {
  if (typeof text !== 'string' || !/^[A-Z2-7]+$/.test(text)) throw new TypeError('Invalid base32 secret');
  let bits = 0, value = 0, output = [];
  for (const char of text) {
    value = (value << 5) | ALPHABET.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}

export function generateTotpSecret(bytes = 20) {
  if (bytes < 16 || bytes > 64) throw new RangeError('Invalid secret length');
  return base32Encode(randomBytes(bytes));
}

export function totpAt(secret, counter, { digits = DEFAULT_DIGITS, algorithm = DEFAULT_ALGORITHM } = {}) {
  const key = base32Decode(secret);
  if (!SUPPORTED_ALGORITHMS.has(algorithm)) throw new RangeError('Unsupported TOTP algorithm');
  if (!Number.isSafeInteger(digits) || digits < 6 || digits > 8) throw new RangeError('Unsupported TOTP digit count');
  if (!Number.isSafeInteger(counter) || counter < 0) throw new RangeError('Invalid TOTP counter');
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac(algorithm, key).update(message).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return String(binary % (10 ** digits)).padStart(digits, '0');
}

export function totpCode(secret, { time = Date.now(), step = DEFAULT_STEP_SECONDS, ...options } = {}) {
  if (!Number.isSafeInteger(time) || time < 0) throw new RangeError('Invalid clock');
  if (!Number.isSafeInteger(step) || step < 15 || step > 300) throw new RangeError('Invalid TOTP step');
  return totpAt(secret, Math.floor(time / 1000 / step), options);
}

export function verifyTotp(secret, code, { time = Date.now(), step = DEFAULT_STEP_SECONDS, window = DEFAULT_WINDOW, ...options } = {}) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return false;
  if (!Number.isSafeInteger(window) || window < 0 || window > 2) throw new RangeError('Invalid TOTP window');
  const current = Math.floor(time / 1000 / step);
  // Evaluate every candidate in the window without early exit to reduce timing variation.
  let matched = false;
  for (let delta = -window; delta <= window; delta++) {
    const counter = current + delta;
    if (counter < 0) continue;
    const candidate = Buffer.from(totpAt(secret, counter, options), 'ascii');
    if (timingSafeEqual(candidate, Buffer.from(code, 'ascii'))) matched = true;
  }
  return matched;
}

export function authenticatorUri({ issuer, account, secret }) {
  if (typeof issuer !== 'string' || !issuer.trim() || typeof account !== 'string' || !account.trim()) {
    throw new TypeError('Issuer and account label required');
  }
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: '6', period: '30' });
  return `otpauth://totp/${label}?${params.toString()}`;
}
