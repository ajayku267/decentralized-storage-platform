import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createKinetikId, totpCode } from '../src/kinetik-id/index.js';
import { generateKey, seal } from '../src/envelope.js';
import { newId } from '../src/identity.js';

const PASSWORD = 'correct-horse-battery-staple-42!';

async function fixture(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'kvault-gateway-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  let clock = 1_700_000_000_000;
  const id = await createKinetikId({
    dataDir: join(root, 'state'),
    objectRoot: join(root, 'objects'),
    now: () => clock,
    ...options,
  });
  async function createAccount(email) {
    const { accountId, verificationChallengeId } = await id.accounts.register({ email, password: PASSWORD });
    const code = id.outbox.list({ destination: email }).at(-1).code;
    await id.accounts.verifyEmail({ challengeId: verificationChallengeId, code });
    const device = await id.devices.register(accountId, { label: 'device' });
    const session = await id.userSessions.issue(accountId, { deviceId: device.deviceId, realm: 'user' });
    return { accountId, device, session, ctx: await id.gateway.authenticate(session.token) };
  }
  return { root, id, createAccount, now: () => clock, advance(ms) { clock += ms; } };
}

function envelopeFor(accountId, size = 64) {
  const objectId = newId();
  return { objectId, envelope: seal(Buffer.alloc(size, 0x41), generateKey(), { accountId, objectId }) };
}

test('gateway rejects forged contexts with substituted owner, device, expiry or CSRF', async t => {
  const { id, createAccount } = await fixture(t);
  const alice = await createAccount('alice@example.test');
  const bob = await createAccount('bob@example.test');
  const { objectId, envelope } = envelopeFor(alice.accountId);
  await id.gateway.put(alice.ctx, objectId, envelope);

  const forgeries = [
    { ...bob.ctx, accountId: alice.accountId },
    { ...alice.ctx, accountId: bob.accountId },
    { ...alice.ctx, deviceId: bob.device.deviceId },
    { ...alice.ctx, expiresAt: alice.ctx.expiresAt + 60_000 },
    { ...alice.ctx, csrfToken: 'forged-csrf' },
    { ...alice.ctx, mfa: true },
    { ...alice.ctx, sessionHash: 'f'.repeat(64) },
    { ...alice.ctx, sessionHash: undefined },
    Object.freeze({ realm: 'user', accountId: alice.accountId }),
  ];
  for (const forged of forgeries) {
    await assert.rejects(id.gateway.get(forged, objectId), err => err.code === 'UNAUTHENTICATED');
    await assert.rejects(id.gateway.put(forged, ...Object.values(envelopeFor(alice.accountId))),
      err => err.code === 'UNAUTHENTICATED');
    await assert.rejects(id.gateway.remove(forged, objectId), err => err.code === 'UNAUTHENTICATED');
    await assert.rejects(id.gateway.usage(forged), err => err.code === 'UNAUTHENTICATED');
  }
  assert.deepEqual(await id.gateway.get(alice.ctx, objectId), envelope);
  assert.equal((await id.gateway.usage(alice.ctx)).bytes, envelope.length);
  assert.equal((await id.gateway.usage(bob.ctx)).bytes, 0);
});

test('gateway rejects revoked, expired and device-revoked contexts on every operation', async t => {
  const { id, createAccount, advance } = await fixture(t, { quotaBytes: 16 * 1024 });
  const user = await createAccount('revoked@example.test');
  const { objectId, envelope } = envelopeFor(user.accountId);

  id.userSessions.revoke(user.session.token);
  await assert.rejects(id.gateway.get(user.ctx, objectId), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.gateway.put(user.ctx, objectId, envelope), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.gateway.remove(user.ctx, objectId), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.gateway.usage(user.ctx), err => err.code === 'UNAUTHENTICATED');

  const second = await createAccount('expiring@example.test');
  const { objectId: id2, envelope: env2 } = envelopeFor(second.accountId);
  await id.gateway.put(second.ctx, id2, env2);
  advance(15 * 60 * 1000); // exact TTL boundary
  await assert.rejects(id.gateway.get(second.ctx, id2), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.gateway.put(second.ctx, ...Object.values(envelopeFor(second.accountId))),
    err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.gateway.remove(second.ctx, id2), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.gateway.usage(second.ctx), err => err.code === 'UNAUTHENTICATED');

  const third = await createAccount('device@example.test');
  const { objectId: id3, envelope: env3 } = envelopeFor(third.accountId);
  await id.gateway.put(third.ctx, id3, env3);
  await id.devices.revoke(third.accountId, third.device.deviceId);
  await assert.rejects(id.gateway.get(third.ctx, id3), err => err.code === 'FORBIDDEN');
  await assert.rejects(id.gateway.put(third.ctx, ...Object.values(envelopeFor(third.accountId))),
    err => err.code === 'FORBIDDEN');
  await assert.rejects(id.gateway.remove(third.ctx, id3), err => err.code === 'FORBIDDEN');
  await assert.rejects(id.gateway.usage(third.ctx), err => err.code === 'FORBIDDEN');
  await assert.rejects(id.gateway.authenticate(third.session.token), err => err.code === 'FORBIDDEN');
});

test('gateway rejects administrator contexts and does not accept admin tokens as user sessions', async t => {
  const { id, createAccount, now } = await fixture(t);
  const user = await createAccount('tenant@example.test');
  const provision = await id.admins.provision({ email: 'admin@example.test', password: PASSWORD, role: 'security-admin' });
  await id.admins.confirmMfa({ adminId: provision.adminId, totpCode: totpCode(provision.secret, { time: now() }) });
  const adminSession = await id.admins.authenticate({
    email: 'admin@example.test', password: PASSWORD, totpCode: totpCode(provision.secret, { time: now() }),
  });
  const adminCtx = await id.adminSessions.authenticate(adminSession.token, { realm: 'admin' });
  const { objectId, envelope } = envelopeFor(user.accountId);

  for (const op of [
    () => id.gateway.get(adminCtx, objectId),
    () => id.gateway.put(adminCtx, objectId, envelope),
    () => id.gateway.remove(adminCtx, objectId),
    () => id.gateway.usage(adminCtx),
  ]) {
    await assert.rejects(op, err => err.code === 'FORBIDDEN');
  }
  await assert.rejects(id.gateway.authenticate(adminSession.token), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.adminSessions.authenticate(user.session.token, { realm: 'admin' }),
    err => err.code === 'UNAUTHENTICATED');
});

test('quota derives from authoritative stored bytes and reconciles a drifted ledger', async t => {
  const { root, id, createAccount } = await fixture(t, { quotaBytes: 600 });
  const user = await createAccount('quota@example.test');
  const first = envelopeFor(user.accountId, 200);
  const second = envelopeFor(user.accountId, 200);
  const third = envelopeFor(user.accountId, 200);
  await id.gateway.put(user.ctx, first.objectId, first.envelope);
  await id.gateway.put(user.ctx, second.objectId, second.envelope);
  assert.equal((await id.gateway.usage(user.ctx)).bytes, first.envelope.length + second.envelope.length);

  // Corrupt the ledger on disk as a crash/partial-write would.
  const ledgerFile = join(root, 'state', 'usage.json');
  await writeFile(ledgerFile, JSON.stringify({ usage: { [user.accountId]: 7 } }), 'utf8');
  assert.equal((await id.gateway.usage(user.ctx)).bytes, first.envelope.length + second.envelope.length);
  assert.equal(JSON.parse(await readFile(ledgerFile, 'utf8')).usage[user.accountId],
    first.envelope.length + second.envelope.length);

  // Quota rejection uses actual bytes, not the ledger, and does not mutate storage.
  await assert.rejects(id.gateway.put(user.ctx, third.objectId, third.envelope),
    err => err.code === 'QUOTA_EXCEEDED');
  await assert.rejects(id.gateway.get(user.ctx, third.objectId), { code: 'ENOENT' });
  assert.equal((await id.gateway.usage(user.ctx)).bytes, first.envelope.length + second.envelope.length);

  assert.equal(await id.gateway.remove(user.ctx, first.objectId), true);
  assert.equal((await id.gateway.usage(user.ctx)).bytes, second.envelope.length);
  assert.equal(JSON.parse(await readFile(ledgerFile, 'utf8')).usage[user.accountId], second.envelope.length);
  await id.gateway.put(user.ctx, third.objectId, third.envelope);
  assert.equal((await id.gateway.usage(user.ctx)).objects, 2);
});

test('failed and concurrent writes keep usage consistent with published objects', async t => {
  const { id, createAccount } = await fixture(t, { quotaBytes: 800 });
  const user = await createAccount('failure@example.test');
  const one = envelopeFor(user.accountId, 200);
  const two = envelopeFor(user.accountId, 200);
  await id.gateway.put(user.ctx, one.objectId, one.envelope);

  // Duplicate write must fail without overwriting or inflating usage.
  await assert.rejects(id.gateway.put(user.ctx, one.objectId, two.envelope), { code: 'EEXIST' });
  assert.equal((await id.gateway.usage(user.ctx)).bytes, one.envelope.length);
  assert.deepEqual(await id.gateway.get(user.ctx, one.objectId), one.envelope);

  // Invalid envelope must fail before quota accounting.
  await assert.rejects(id.gateway.put(user.ctx, two.objectId, Buffer.from('cleartext')), RangeError);
  assert.equal((await id.gateway.usage(user.ctx)).bytes, one.envelope.length);

  // Concurrent distinct writes of 200 bytes each: only one can fit in 600 total.
  const [a, b, c] = [envelopeFor(user.accountId, 200), envelopeFor(user.accountId, 200), envelopeFor(user.accountId, 200)];
  const results = await Promise.allSettled([a, b, c].map(item => id.gateway.put(user.ctx, item.objectId, item.envelope)));
  const succeeded = results.filter(r => r.status === 'fulfilled').length;
  const quotaFailures = results.filter(r => r.status === 'rejected' && r.reason.code === 'QUOTA_EXCEEDED').length;
  assert.equal(succeeded, 2);
  assert.equal(quotaFailures, 1);
  assert.equal((await id.gateway.usage(user.ctx)).bytes, 696);
  assert.equal((await id.gateway.usage(user.ctx)).objects, 3);
});
