import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SessionRegistry, SessionError } from '../src/sessions.js';
import { AuthorizedObjectStore } from '../src/authorized-store.js';
import { LocalObjectStore } from '../src/local-store.js';
import { newId } from '../src/identity.js';
import { generateKey, seal, unseal } from '../src/envelope.js';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'kvault-auth-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const sessions = new SessionRegistry();
  return { sessions, service: new AuthorizedObjectStore(sessions, new LocalObjectStore(root)) };
}
test('opaque tokens bind to separately verified account IDs', () => {
  const sessions = new SessionRegistry(), a = newId(), b = newId();
  const ta = sessions.issueForVerifiedAccount(a), tb = sessions.issueForVerifiedAccount(b);
  assert.match(ta, /^[a-f0-9]{64}$/);
  assert.notEqual(ta, tb);
  assert.equal(sessions.authenticate(ta), a);
  assert.equal(sessions.authenticate(tb), b);
  assert.throws(() => sessions.issueForVerifiedAccount('../bad'), TypeError);
});
test('missing, malformed and unknown tokens fail closed', () => {
  const sessions = new SessionRegistry();
  for (const token of [undefined, null, 123, {}, '', 'x', 'a'.repeat(64)]) {
    assert.throws(() => sessions.authenticate(token), SessionError);
  }
});
test('expiry is enforced exactly at TTL boundary', () => {
  let now = 100;
  const sessions = new SessionRegistry({ now: () => now, ttlMs: 10 });
  const account = newId(), token = sessions.issueForVerifiedAccount(account);
  now = 109;
  assert.equal(sessions.authenticate(token), account);
  now = 110;
  assert.throws(() => sessions.authenticate(token), SessionError);
});
test('revocation invalidates individual tokens and all account sessions', () => {
  const sessions = new SessionRegistry(), account = newId(), other = newId();
  const one = sessions.issueForVerifiedAccount(account), two = sessions.issueForVerifiedAccount(account);
  const three = sessions.issueForVerifiedAccount(other);
  assert.equal(sessions.revoke(one), true);
  assert.equal(sessions.revoke(one), false);
  assert.throws(() => sessions.authenticate(one), SessionError);
  assert.equal(sessions.revokeAccount(account), 1);
  assert.throws(() => sessions.authenticate(two), SessionError);
  assert.equal(sessions.authenticate(three), other);
});
test('bounded session capacity fails closed and expired sessions free capacity', () => {
  let now = 0;
  const sessions = new SessionRegistry({ now: () => now, ttlMs: 10, maxSessions: 1 });
  sessions.issueForVerifiedAccount(newId());
  assert.throws(() => sessions.issueForVerifiedAccount(newId()), /capacity/);
  now = 10;
  const account = newId();
  assert.equal(sessions.authenticate(sessions.issueForVerifiedAccount(account)), account);
});
test('session registry rejects invalid bounds', () => {
  for (const opts of [{ttlMs:0}, {ttlMs:86400001}, {maxSessions:0}, {maxSessions:10001}]) {
    assert.throws(() => new SessionRegistry(opts), RangeError);
  }
});
test('unauthenticated operations never call the underlying adapter', async () => {
  const sessions = new SessionRegistry();
  let calls = 0;
  const store = { put(){calls++}, get(){calls++}, remove(){calls++} };
  const facade = new AuthorizedObjectStore(sessions, store);
  for (const [method, args] of [['put',[newId(),Buffer.alloc(0)]],['get',[newId()]],['remove',[newId()]]]) {
    await assert.rejects(facade[method](null,...args), SessionError);
  }
  assert.equal(calls,0);
});
test('authenticated tenant can store and restore ciphertext', async t => {
  const {sessions,service} = await fixture(t);
  const accountId = newId(), objectId = newId(), key = generateKey(), token = sessions.issueForVerifiedAccount(accountId);
  const scope = {accountId,objectId}, data = Buffer.from('synthetic drive file');
  await service.put(token,objectId,seal(data,key,scope));
  assert.deepEqual(unseal(await service.get(token,objectId),key,scope),data);
  assert.equal(await service.remove(token,objectId),true);
  await assert.rejects(service.get(token,objectId),{code:'ENOENT'});
});
test('other tenant cannot read, overwrite or delete victim object; same ID is isolated', async t => {
  const {sessions,service} = await fixture(t);
  const objectId = newId(), a = newId(), b = newId();
  const ta = sessions.issueForVerifiedAccount(a), tb = sessions.issueForVerifiedAccount(b);
  const ka = generateKey(), kb = generateKey(), sa = {accountId:a,objectId}, sb = {accountId:b,objectId};
  const ea = seal(Buffer.from('owner only'),ka,sa), eb = seal(Buffer.from('other tenant'),kb,sb);
  await service.put(ta,objectId,ea);
  await assert.rejects(service.get(tb,objectId),{code:'ENOENT'});
  assert.equal(await service.remove(tb,objectId),false);
  await service.put(tb,objectId,eb);
  assert.deepEqual(await service.get(ta,objectId),ea);
  assert.deepEqual(await service.get(tb,objectId),eb);
  assert.throws(() => unseal(eb,ka,sa));
  await service.remove(tb,objectId);
  assert.deepEqual(await service.get(ta,objectId),ea);
});
test('revoked session cannot access an existing object', async t => {
  const {sessions,service} = await fixture(t);
  const accountId = newId(), objectId = newId(), token = sessions.issueForVerifiedAccount(accountId);
  await service.put(token,objectId,seal(Buffer.from('data'),generateKey(),{accountId,objectId}));
  sessions.revoke(token);
  await assert.rejects(service.get(token,objectId),SessionError);
  await assert.rejects(service.remove(token,objectId),SessionError);
});
