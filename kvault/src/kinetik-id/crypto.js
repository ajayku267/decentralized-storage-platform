import { createHash, createPublicKey, createSign, createVerify, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCb);
const SCRYPT_N = 16_384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 32;
const MAX_PASSWORD_BYTES = 1024;
const MIN_PASSWORD_BYTES = 12;
const HASH_PATTERN = /^scrypt\$(\d+)\$(\d+)\$(\d+)\$([a-f0-9]{32})\$([a-f0-9]{64})$/;

// Fixed dummy verifier for unknown-account login attempts to reduce timing disclosure.
// Parameters are identical to the default policy; the salt is public and meaningless.
const DUMMY_HASH = 'scrypt$16384$8$1$00000000000000000000000000000000$' +
  '0000000000000000000000000000000000000000000000000000000000000000';

export function randomHex(bytes = 32) {
  if (!Number.isSafeInteger(bytes) || bytes < 8 || bytes > 64) throw new RangeError('Invalid token length');
  return randomBytes(bytes).toString('hex');
}

export function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = Buffer.from(sha256Hex(a), 'hex');
  const right = Buffer.from(sha256Hex(b), 'hex');
  return timingSafeEqual(left, right);
}

export function validatePassword(password) {
  if (typeof password !== 'string') throw new TypeError('Password must be a string');
  const bytes = Buffer.byteLength(password, 'utf8');
  if (bytes < MIN_PASSWORD_BYTES) throw new RangeError('Password must be at least 12 bytes');
  if (bytes > MAX_PASSWORD_BYTES) throw new RangeError('Password is too long');
  if (password.includes('\0')) throw new RangeError('Password contains invalid characters');
  return password;
}

export async function hashPassword(password, { N = SCRYPT_N, r = SCRYPT_R, p = SCRYPT_P, salt = randomBytes(16) } = {}) {
  validatePassword(password);
  if (!Number.isSafeInteger(N) || N < 16384 || N > 131072 || (N & (N - 1)) !== 0) {
    throw new RangeError('Invalid scrypt N');
  }
  if (!Number.isSafeInteger(r) || r < 1 || r > 32 || !Number.isSafeInteger(p) || p < 1 || p > 16) {
    throw new RangeError('Invalid scrypt cost parameters');
  }
  if (!(salt instanceof Uint8Array) || salt.length !== 16) throw new TypeError('Invalid salt');
  const derived = await scrypt(Buffer.from(password, 'utf8'), Buffer.from(salt), SCRYPT_KEYLEN, { N, r, p, maxmem: 256 * 1024 * 1024 });
  return `scrypt$${N}$${r}$${p}$${Buffer.from(salt).toString('hex')}$${derived.toString('hex')}`;
}

export async function verifyPassword(password, encoded) {
  if (typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) return false;
  const match = typeof encoded === 'string' ? HASH_PATTERN.exec(encoded) : null;
  if (!match) return false;
  const N = Number(match[1]), r = Number(match[2]), p = Number(match[3]);
  if (N < 16384 || N > 131072 || (N & (N - 1)) !== 0 || r < 1 || r > 32 || p < 1 || p > 16) return false;
  const salt = Buffer.from(match[4], 'hex');
  const expected = Buffer.from(match[5], 'hex');
  const derived = await scrypt(Buffer.from(password, 'utf8'), salt, expected.length, { N, r, p, maxmem: 256 * 1024 * 1024 });
  return timingSafeEqual(derived, expected);
}

export async function verifyPasswordOrDummy(password, encoded) {
  const valid = await verifyPassword(password, encoded);
  if (!encoded) await verifyPassword(password, DUMMY_HASH).catch(() => false);
  return valid;
}

export function base64urlEncode(buffer) {
  return Buffer.from(buffer).toString('base64url');
}

export function base64urlDecode(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new TypeError('Invalid base64url value');
  return Buffer.from(value, 'base64url');
}

const RSA_SIGN_ALG = 'RSA-SHA256';
const MAX_JWT_BYTES = 8192;

// Convert an RSA JWK (n, e) to a DER SPKI public key without external dependencies.
function jwkToSpki(jwk) {
  if (!jwk || jwk.kty !== 'RSA' || typeof jwk.n !== 'string' || typeof jwk.e !== 'string') {
    throw new TypeError('Unsupported JWK');
  }
  const modulus = base64urlDecode(jwk.n);
  const exponent = base64urlDecode(jwk.e);
  if (modulus.length < 256 || modulus.length > 1024 || exponent.length === 0 || exponent.length > 4) {
    throw new TypeError('Invalid RSA JWK dimensions');
  }
  const encodeLength = (len) => {
    if (len < 128) return Buffer.from([len]);
    if (len <= 255) return Buffer.from([0x81, len]);
    if (len <= 65535) return Buffer.from([0x82, len >>> 8, len & 0xff]);
    throw new TypeError('JWK too large');
  };
  const encodeInteger = (buf) => Buffer.concat([Buffer.from([0x02]), encodeLength(buf.length), buf]);
  // JWK integers are unsigned big-endian (may carry a leading zero).
  // ASN.1 INTEGER is signed: strip redundant zeros, then prepend 0x00 when needed.
  const stripZeros = (buf) => {
    let i = 0;
    while (i < buf.length - 1 && buf[i] === 0) i++;
    return buf.subarray(i);
  };
  const n = stripZeros(modulus);
  const e = stripZeros(exponent);
  const paddedN = n[0] & 0x80 ? Buffer.concat([Buffer.from([0]), n]) : n;
  const paddedE = e[0] & 0x80 ? Buffer.concat([Buffer.from([0]), e]) : e;
  const sequence = Buffer.concat([encodeInteger(paddedN), encodeInteger(paddedE)]);
  const rsaPublicKey = Buffer.concat([Buffer.from([0x30]), encodeLength(sequence.length), sequence]);
  const algorithm = Buffer.from('300d06092a864886f70d0101010500', 'hex');
  const bitString = Buffer.concat([Buffer.from([0x03]), encodeLength(rsaPublicKey.length + 1), Buffer.from([0]), rsaPublicKey]);
  const outer = Buffer.concat([algorithm, bitString]);
  return Buffer.concat([Buffer.from([0x30]), encodeLength(outer.length), outer]);
}

export function signJwtRs256(payload, privateKeyPem, { kid } = {}) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new TypeError('JWT claims must be an object');
  const header = { alg: RSA_SIGN_ALG, typ: 'JWT', ...(kid ? { kid } : {}) };
  const signingInput = base64urlEncode(JSON.stringify(header)) + '.' + base64urlEncode(JSON.stringify(payload));
  const signer = createSign(RSA_SIGN_ALG);
  signer.update(signingInput, 'ascii');
  return signingInput + '.' + signer.sign(privateKeyPem).toString('base64url');
}

export function verifyJwtRs256(token, jwks) {
  if (typeof token !== 'string' || Buffer.byteLength(token, 'ascii') > MAX_JWT_BYTES) throw new Error('Invalid JWT');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Invalid JWT structure');
  let header, payload;
  try {
    header = JSON.parse(base64urlDecode(parts[0]).toString('utf8'));
    payload = JSON.parse(base64urlDecode(parts[1]).toString('utf8'));
  } catch {
    throw new Error('Invalid JWT encoding');
  }
  if (!header || header.alg !== RSA_SIGN_ALG || header.typ !== 'JWT' || typeof header.kid !== 'string') {
    throw new Error('Unsupported JWT algorithm or header');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('Invalid JWT claims');
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find(key => key && key.kid === header.kid && key.kty === 'RSA' && key.use !== 'enc');
  if (!jwk) throw new Error('Unknown signing key');
  let spki;
  try {
    spki = jwkToSpki(jwk);
  } catch {
    throw new Error('Unsupported signing key');
  }
  const verifier = createVerify(RSA_SIGN_ALG);
  verifier.update(parts[0] + '.' + parts[1], 'ascii');
  let signature;
  try {
    signature = base64urlDecode(parts[2]);
  } catch {
    throw new Error('Invalid JWT signature');
  }
  const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (!verifier.verify(publicKey, signature)) {
    throw new Error('Invalid JWT signature');
  }
  return Object.freeze(payload);
}
