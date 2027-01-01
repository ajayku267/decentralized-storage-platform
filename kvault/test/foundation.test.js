import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile, writeFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKey, seal, unseal, MAX_PLAINTEXT_BYTES, validateEnvelope } from '../src/envelope.js';
import { LocalObjectStore } from '../src/local-store.js';
import { newId } from '../src/identity.js';

const payload = Buffer.from('synthetic bookmark backup, no real user data');
const scope = () => ({ accountId: newId(), objectId: newId() });
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'kvault-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return { root, store: new LocalObjectStore(root) };
}
test('authenticated encryption round trip', () => {
  const key = generateKey(), ctx = scope();
  const encrypted = seal(payload, key, ctx);
  assert.deepEqual(unseal(encrypted, key, ctx), payload);
  assert.equal(encrypted.includes(payload), false);
  assert.notDeepEqual(seal(payload, key, ctx), encrypted);
});
test('wrong key, tenant or object cannot decrypt', () => {
  const key = generateKey(), ctx = scope();
  const encrypted = seal(payload, key, ctx);
  assert.throws(() => unseal(encrypted, generateKey(), ctx));
  assert.throws(() => unseal(encrypted, key, { ...ctx, accountId: newId() }));
  assert.throws(() => unseal(encrypted, key, { ...ctx, objectId: newId() }));
});
test('ciphertext and authentication tag tampering rejected', () => {
  const key = generateKey(), ctx = scope();
  for (const index of [16, 32]) {
    const encrypted = seal(payload, key, ctx);
    encrypted[index] ^= 1;
    assert.throws(() => unseal(encrypted, key, ctx));
  }
});
test('invalid formats, short keys and oversized input rejected', () => {
  const ctx = scope(), key = generateKey();
  assert.throws(() => seal(payload, Buffer.alloc(31), ctx));
  assert.throws(() => validateEnvelope(Buffer.from('KV01')));
  assert.throws(() => seal(Buffer.alloc(MAX_PLAINTEXT_BYTES + 1), key, ctx));
  assert.throws(() => seal(payload, key, { ...ctx, accountId: '../other' }));
});
test('zero-byte payload can roundtrip', () => {
  const key = generateKey(), ctx = scope();
  assert.deepEqual(unseal(seal(Buffer.alloc(0), key, ctx), key, ctx), Buffer.alloc(0));
});
test('persist encrypted backup and restore in a fresh store instance', async t => {
  const { root, store } = await fixture(t), ctx = scope(), key = generateKey();
  const envelope = seal(payload, key, ctx);
  await store.put(ctx.accountId, ctx.objectId, envelope);
  const raw = await readFile(join(root, ctx.accountId, ctx.objectId + '.kv'));
  assert.deepEqual(raw, envelope);
  assert.equal(raw.includes(payload), false);
  assert.deepEqual(unseal(await new LocalObjectStore(root).get(ctx.accountId, ctx.objectId), key, ctx), payload);
  assert.equal((await readdir(join(root, ctx.accountId))).length, 1);
});
test('separate account namespaces cannot read or delete each other’s stored object by ID alone', async t => {
  const { store } = await fixture(t), ctx = scope(), other = newId(), key = generateKey();
  await store.put(ctx.accountId, ctx.objectId, seal(payload, key, ctx));
  await assert.rejects(store.get(other, ctx.objectId), { code: 'ENOENT' });
  assert.equal(await store.remove(other, ctx.objectId), false);
  assert.deepEqual(unseal(await store.get(ctx.accountId, ctx.objectId), key, ctx), payload);
});
test('duplicate write fails without clobbering original', async t => {
  const { store } = await fixture(t), ctx = scope(), key = generateKey();
  await store.put(ctx.accountId, ctx.objectId, seal(payload, key, ctx));
  await assert.rejects(store.put(ctx.accountId, ctx.objectId, seal(Buffer.from('different'), key, ctx)), { code: 'EEXIST' });
  assert.deepEqual(unseal(await store.get(ctx.accountId, ctx.objectId), key, ctx), payload);
});
test('concurrent writes publish exactly one intact object', async t => {
  const { store } = await fixture(t), ctx = scope(), key = generateKey();
  const values = ['first', 'second'].map(x => seal(Buffer.from(x), key, ctx));
  const results = await Promise.allSettled(values.map(x => store.put(ctx.accountId, ctx.objectId, x)));
  assert.equal(results.filter(x => x.status === 'fulfilled').length, 1);
  const stored = unseal(await store.get(ctx.accountId, ctx.objectId), key, ctx).toString();
  assert.equal(stored, results[0].status === 'fulfilled' ? 'first' : 'second');
});
test('delete and missing object do not report false success', async t => {
  const { store } = await fixture(t), ctx = scope(), key = generateKey();
  await assert.rejects(store.get(ctx.accountId, ctx.objectId), { code: 'ENOENT' });
  assert.equal(await store.remove(ctx.accountId, ctx.objectId), false);
  await store.put(ctx.accountId, ctx.objectId, seal(payload, key, ctx));
  assert.equal(await store.remove(ctx.accountId, ctx.objectId), true);
  await assert.rejects(store.get(ctx.accountId, ctx.objectId), { code: 'ENOENT' });
});
test('path traversal and invalid IDs rejected before storage access', async t => {
  const { store } = await fixture(t), ctx = scope();
  await assert.rejects(store.get('../', ctx.objectId), TypeError);
  await assert.rejects(store.remove(ctx.accountId, '/tmp/file'), TypeError);
  await assert.rejects(store.put(ctx.accountId, 'a'.repeat(32) + '/x', seal(payload, generateKey(), ctx)), TypeError);
});
test('storage failure is surfaced rather than simulated success', async t => {
  const { root } = await fixture(t), ctx = scope();
  const file = join(root, 'not-directory');
  await writeFile(file, 'blocked');
  const bad = new LocalObjectStore(file);
  await assert.rejects(bad.put(ctx.accountId, ctx.objectId, seal(payload, generateKey(), ctx)));
});
test('stored ciphertext corruption cannot be restored', async t => {
  const { root, store } = await fixture(t), ctx = scope(), key = generateKey();
  const enc = seal(payload, key, ctx);
  await store.put(ctx.accountId, ctx.objectId, enc);
  enc[enc.length - 1] ^= 1;
  await writeFile(join(root, ctx.accountId, ctx.objectId + '.kv'), enc);
  assert.throws(() => unseal(enc, key, ctx));
  const stored = await store.get(ctx.accountId, ctx.objectId);
  assert.throws(() => unseal(stored, key, ctx));
});
test('unknown envelope versions and cleartext records rejected', async t => {
  const { store } = await fixture(t), ctx = scope(), key = generateKey();
  await assert.rejects(store.put(ctx.accountId, ctx.objectId, payload));
  const enc = seal(payload, key, ctx);
  enc[3] = '9'.charCodeAt(0);
  await assert.rejects(store.put(ctx.accountId, ctx.objectId, enc), /Unsupported envelope/);
});
