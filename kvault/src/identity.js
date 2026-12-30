import { randomBytes } from 'node:crypto';

const ID = /^[a-f0-9]{32}$/;
export function newId() {
  return randomBytes(16).toString('hex');
}
export function validateId(value) {
  if (typeof value !== 'string' || !ID.test(value)) {
    throw new TypeError('Expected an opaque 32-character lowercase hexadecimal ID');
  }
  return value;
}
