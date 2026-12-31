import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createKinetikId, totpCode } from '../src/kinetik-id/index.js';
import { createKinetikIdServer } from '../src/kinetik-id/http-server.js';
import {
  generateMasterKey, generateRecoveryKey, deriveKekFromRecoveryKey, wrapMasterKey,
  unwrapMasterKey, encryptManifest, decryptManifest, manifestObjectId, emptyManifest,
} from '../src/drive/index.js';
import { seal, unseal } from '../src/envelope.js';
import { newId } from '../src/identity.js';

const PASSWORD = 'correct-horse-battery-staple-42!';

async function fixture(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'kvault-drive-http-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const id = await createKinetikId({
    dataDir: join(root, 'state'),
    objectRoot: join(root, 'objects'),
    ...options,
  });
  const api = createKinetikIdServer(id, { host: '127.0.0.1', port: 0 });
  const { origin } = await api.start();
  t.after(() => api.close());

  async function call(path, { method = 'GET', body, headers = {}, token, cookie, csrf, raw = false } = {}) {
    const h = { ...headers };
    if (token) h.authorization = `Bearer ${token}`;
    if (cookie) h.cookie = cookie;
    if (csrf) h['x-kinetik-csrf'] = csrf;
    let payload;
    if (body !== undefined) {
      if (raw) {
        payload = body;
        h['content-type'] = 'application/vnd.kinetik.kvault+binary';
      } else {
        payload = JSON.stringify(body);
        h['content-type'] = 'application/json';
      }
    }
    const response = await fetch(origin + path, { method, headers: h, body: payload });
    const contentType = response.headers.get('content-type') || '';
    const data = contentType.includes('json') ? await response.json() : Buffer.from(await response.arrayBuffer());
    return { status: response.status, data, headers: response.headers };
  }

  async function user(email) {
    const registered = await call('/v1/auth/register', { method: 'POST', body: { email, password: PASSWORD } });
    assert.equal(registered.status, 202);
    const message = id.outbox.list({ destination: email }).at(-1);
    const verified = await call('/v1/auth/verify-email', {
      method: 'POST', body: { challengeId: registered.data.verificationChallengeId, code: message.code },
    });
    assert.equal(verified.status, 200);
    const login = await call('/v1/auth/login', {
      method: 'POST', body: { email, password: PASSWORD }, headers: { 'x-kinetik-session': 'bearer' },
    });
    assert.equal(login.status, 200);
    return login.data;
  }

  async function admin(email = 'admin-drive@example.test', role = 'security-admin') {
    const provisioned = await id.admins.provision({ email, password: PASSWORD, role });
    await id.admins.confirmMfa({ adminId: provisioned.adminId, totpCode: totpCode(provisioned.secret) });
    const login = await call('/v1/admin/login', {
      method: 'POST', body: { email, password: PASSWORD, totpCode: totpCode(provisioned.secret) },
      headers: { 'x-kinetik-session': 'bearer' },
    });
    assert.equal(login.status, 200);
    return login.data;
  }

  return { root, id, api, origin, call, user, admin };
}

test('Drive HTTP routes enforce per-account isolation and hide user plaintext', async t => {
  const { id, call, user, admin } = await fixture(t, { quotaBytes: 8192 });
  const alice = await user('alice-http-drive@example.test');
  const bob = await user('bob-http-drive@example.test');
  const masterKey = generateMasterKey();
  const recoveryKey = generateRecoveryKey();
  const kek = deriveKekFromRecoveryKey(recoveryKey);
  const slotId = newId();
  const slotEnvelope = wrapMasterKey(masterKey, kek, { accountId: alice.accountId, slotId });

  // State is scoped to the authenticated tenant.
  const stateA = await call('/v1/drive/state', { token: alice.token });
  assert.equal(stateA.status, 200);
  assert.equal(stateA.data.manifestObjectId, manifestObjectId(alice.accountId));
  assert.equal(stateA.data.usageBytes, 0);
  assert.equal(stateA.data.manifestVersion, 0);
  const stateB = await call('/v1/drive/state', { token: bob.token });
  assert.equal(stateB.data.manifestObjectId, manifestObjectId(bob.accountId));

  // Key slot upload and unwrap by owner only.
  const slotPut = await call('/v1/drive/key-slots', {
    method: 'POST', token: alice.token, body: { slotId, label: 'recovery', envelope: slotEnvelope.toString('base64') },
  });
  assert.equal(slotPut.status, 201);
  assert.deepEqual(unwrapMasterKey(slotEnvelope, kek, { accountId: alice.accountId, slotId }), masterKey);
  const slotGet = await call(`/v1/drive/key-slots/${slotId}`, { token: alice.token });
  assert.equal(slotGet.status, 200);
  assert.deepEqual(slotGet.data, slotEnvelope);
  assert.equal((await call(`/v1/drive/key-slots/${slotId}`, { token: bob.token })).status, 404);
  assert.equal((await call('/v1/drive/key-slots', { token: bob.token })).data.keySlots.length, 0);
  assert.equal((await call(`/v1/drive/objects/${slotId}`, { token: alice.token })).status, 404);

  // Encrypted object upload and download.
  const objectId = newId();
  const plaintext = Buffer.from('synthetic tenant-only content');
  const envelope = seal(plaintext, masterKey, { accountId: alice.accountId, objectId });
  const uploaded = await call('/v1/drive/objects', {
    method: 'POST', token: alice.token, body: envelope, raw: true,
    headers: { 'x-kinetik-object-id': objectId, 'x-kinetik-object-kind': 'file_version' },
  });
  assert.equal(uploaded.status, 201);
  assert.equal(uploaded.data.objectId, objectId);
  const downloaded = await call(`/v1/drive/objects/${objectId}`, { token: alice.token });
  assert.equal(downloaded.status, 200);
  assert.deepEqual(unseal(downloaded.data, masterKey, { accountId: alice.accountId, objectId }), plaintext);
  assert.equal(downloaded.data.includes(plaintext), false);

  // Cross-account and owner-parameter tampering are refused.
  assert.equal((await call(`/v1/drive/objects/${objectId}`, { token: bob.token })).status, 404);
  assert.equal((await call(`/v1/drive/objects/${objectId}`, { method: 'DELETE', token: bob.token })).status, 404);
  assert.equal((await call('/v1/drive/objects?owner=' + alice.accountId, { token: bob.token })).status, 400);
  assert.equal((await call('/v1/drive/state?accountId=' + alice.accountId, { token: bob.token })).status, 400);
  assert.equal((await call('/v1/drive/state?userId=' + alice.accountId, { token: bob.token })).status, 400);
  // The same objectId is a distinct namespace under Bob's account, not a collision.
  const bobUpload = await call('/v1/drive/objects', {
    method: 'POST', token: bob.token, body: envelope, raw: true,
    headers: { 'x-kinetik-object-id': objectId },
  });
  assert.equal(bobUpload.status, 201);
  assert.equal((await call(`/v1/drive/objects/${objectId}`, { method: 'DELETE', token: bob.token })).status, 200);
  assert.equal((await call(`/v1/drive/objects/${objectId}`, { token: bob.token })).status, 404);
  assert.equal((await call(`/v1/drive/objects/${objectId}`, { token: alice.token })).status, 200);

  // Encrypted manifest with CAS and cross-account isolation.
  const manifestId = manifestObjectId(alice.accountId);
  assert.equal((await call('/v1/drive/key-slots', {
    method: 'POST', token: alice.token,
    body: { slotId: manifestId, label: 'recovery', envelope: slotEnvelope.toString('base64') },
  })).status, 400);
  const manifestScope = { accountId: alice.accountId, objectId: manifestId };
  const manifest = emptyManifest();
  const manifestEnvelope = encryptManifest(manifest, masterKey, manifestScope);
  assert.equal(manifestEnvelope.includes(plaintext), false);
  const putManifest = await call('/v1/drive/manifest', {
    method: 'PUT', token: alice.token, body: manifestEnvelope, raw: true,
    headers: { 'x-kinetik-manifest-version': '0' },
  });
  assert.equal(putManifest.status, 200);
  assert.equal(putManifest.data.manifestVersion, 1);
  assert.equal((await call('/v1/drive/manifest', {
    method: 'PUT', token: alice.token, body: manifestEnvelope, raw: true,
    headers: { 'x-kinetik-manifest-version': '0' },
  })).status, 409);
  const gotManifest = await call('/v1/drive/manifest', { token: alice.token });
  assert.equal(gotManifest.status, 200);
  assert.deepEqual(decryptManifest(gotManifest.data, masterKey, manifestScope), manifest);
  assert.equal((await call('/v1/drive/manifest', { token: bob.token })).status, 404);

  // Administrator has only operational quota control; no user data paths.
  const root = await admin();
  for (const path of [
    '/v1/drive/state', '/v1/drive/manifest', '/v1/drive/key-slots',
    `/v1/drive/key-slots/${slotId}`, `/v1/drive/objects/${objectId}`,
  ]) {
    assert.ok([401, 403].includes((await call(path, { token: root.token })).status), path);
  }
  const quota = await call(`/v1/admin/accounts/${alice.accountId}/quota`, {
    method: 'POST', token: root.token, body: { quotaBytes: 4096 },
  });
  assert.equal(quota.status, 200);
  assert.equal((await call('/v1/drive/state', { token: alice.token })).data.quotaBytes, 4096);
  assert.ok([401, 403].includes((await call(`/v1/admin/accounts/${alice.accountId}/quota`, {
    method: 'POST', token: alice.token, body: { quotaBytes: 9999 },
  })).status));

  // Revocation invalidates every Drive HTTP route immediately.
  id.userSessions.revoke(alice.token);
  assert.equal((await call('/v1/drive/state', { token: alice.token })).status, 401);
  assert.equal((await call(`/v1/drive/objects/${objectId}`, { token: alice.token })).status, 401);
  assert.equal((await id.audit.verify()).valid, true);
});

test('Drive cookie sessions require CSRF for state-changing operations', async t => {
  const { id, call, user } = await fixture(t);
  const registered = await call('/v1/auth/register', {
    method: 'POST', body: { email: 'cookie-drive@example.test', password: PASSWORD },
  });
  assert.equal(registered.status, 202);
  const code = id.outbox.list({ destination: 'cookie-drive@example.test' }).at(-1).code;
  await call('/v1/auth/verify-email', {
    method: 'POST', body: { challengeId: registered.data.verificationChallengeId, code },
  });
  const login = await call('/v1/auth/login', {
    method: 'POST', body: { email: 'cookie-drive@example.test', password: PASSWORD },
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const csrf = login.data.csrfToken;

  assert.equal((await call('/v1/drive/state', { cookie })).status, 200);
  assert.equal((await call('/v1/drive/key-slots', { method: 'POST', cookie, body: {} })).status, 403);
  assert.equal((await call('/v1/drive/key-slots', {
    method: 'POST', cookie, csrf, body: {},
  })).status, 400); // invalid payload, but CSRF accepted
  // After a page reload the dashboard recovers the current CSRF token from /me.
  const me = await call('/v1/auth/me', { cookie });
  assert.equal(me.status, 200);
  assert.equal(typeof me.data.csrfToken, 'string');
  assert.equal((await call('/v1/drive/key-slots', {
    method: 'POST', cookie, csrf: me.data.csrfToken, body: {},
  })).status, 400);
  const created = await user('unused-cookie-drive@example.test');
  assert.equal(created.accountId.length, 32);
});

test('Drive dashboard assets render from same origin with strict CSP', async t => {
  const { root, id, api } = await fixture(t);
  const dashboardDir = join(root, 'dashboard');
  await mkdir(dashboardDir, { recursive: true });
  await writeFile(join(dashboardDir, 'index.html'), '<html><body>K·VAULT Drive</body></html>');
  await writeFile(join(dashboardDir, 'app.js'), 'console.log("kvault");');
  const apiWithUi = createKinetikIdServer(id, { host: '127.0.0.1', port: 0, dashboardDir });
  const { origin } = await apiWithUi.start();
  t.after(() => apiWithUi.close());

  const page = await fetch(origin + '/drive');
  assert.equal(page.status, 200);
  assert.match(await page.text(), /K·VAULT Drive/);
  assert.match(page.headers.get('content-security-policy') ?? '', /default-src 'self'/);
  assert.equal((await fetch(origin + '/drive/app.js')).status, 200);
  assert.equal((await fetch(origin + '/drive/../../state/usage.json')).status, 404);
});
