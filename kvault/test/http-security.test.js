import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createKinetikId } from '../src/kinetik-id/index.js';
import { createKinetikIdServer } from '../src/kinetik-id/http-server.js';
import { OidcClient } from '../src/kinetik-id/oidc.js';
import { totpCode } from '../src/kinetik-id/totp.js';
import { generateKey, seal, unseal } from '../src/envelope.js';
import { newId } from '../src/identity.js';

const PASSWORD = 'correct-horse-battery-staple-42!';

async function fixture(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'kinetik-http-test-'));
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

  async function createVerifiedAccount(email, password = PASSWORD, deviceLabel = 'test-device') {
    const registered = await call('/v1/auth/register', { method: 'POST', body: { email, password } });
    assert.equal(registered.status, 202);
    const message = id.outbox.list({ destination: email }).at(-1);
    const verified = await call('/v1/auth/verify-email', {
      method: 'POST', body: { challengeId: registered.data.verificationChallengeId, code: message.code },
    });
    assert.equal(verified.status, 200);
    const login = await call('/v1/auth/login', {
      method: 'POST',
      body: { email, password, deviceLabel },
      headers: { 'x-kinetik-session': 'bearer' },
    });
    assert.equal(login.status, 200);
    return {
      accountId: login.data.accountId,
      token: login.data.token,
      deviceId: login.data.deviceId,
      csrfToken: login.data.csrfToken,
    };
  }

  async function createActiveAdmin({ email, password = PASSWORD, role = 'security-admin' } = {}) {
    const provisioned = await id.admins.provision({ email, password, role });
    const codes = await id.admins.confirmMfa({ adminId: provisioned.adminId, totpCode: totpCode(provisioned.secret) });
    const login = await call('/v1/admin/login', {
      method: 'POST',
      body: { email, password, totpCode: totpCode(provisioned.secret) },
      headers: { 'x-kinetik-session': 'bearer' },
    });
    assert.equal(login.status, 200);
    return { ...provisioned, recoveryCodes: codes.recoveryCodes, token: login.data.token, adminId: login.data.accountId };
  }

  return { id, api, origin, call, createVerifiedAccount, createActiveAdmin };
}

test('HTTP storage operations fail closed without verified user session', async t => {
  const { call } = await fixture(t);
  const objectId = newId();
  const envelope = seal(Buffer.from('data'), generateKey(), { accountId: newId(), objectId });
  for (const token of [undefined, '', 'a'.repeat(64), 'not-a-token']) {
    const opts = { token };
    assert.equal((await call(`/v1/objects/${objectId}`, { method: 'PUT', body: envelope, raw: true, ...opts })).status, 401);
    assert.equal((await call(`/v1/objects/${objectId}`, opts)).status, 401);
    assert.equal((await call(`/v1/objects/${objectId}`, { method: 'DELETE', ...opts })).status, 401);
  }
});

test('verified session stores real ciphertext, rejects owner override and quota overflow', async t => {
  const { call, createVerifiedAccount, id } = await fixture(t, { quotaBytes: 4096 });
  const user = await createVerifiedAccount('owner@example.test');
  const objectId = newId();
  const key = generateKey();
  const scope = { accountId: user.accountId, objectId };
  const envelope = seal(Buffer.from('real encrypted content'), key, scope);

  assert.equal((await call(`/v1/objects/${objectId}?owner=${newId()}`, {
    method: 'PUT', token: user.token, body: envelope, raw: true,
  })).status, 400);
  const put = await call(`/v1/objects/${objectId}`, { method: 'PUT', token: user.token, body: envelope, raw: true });
  assert.equal(put.status, 201);
  assert.equal(put.data.bytes, envelope.length);
  const fetched = await call(`/v1/objects/${objectId}`, { token: user.token });
  assert.equal(fetched.status, 200);
  assert.deepEqual(unseal(fetched.data, key, scope), Buffer.from('real encrypted content'));

  const duplicate = await call(`/v1/objects/${objectId}`, { method: 'PUT', token: user.token, body: envelope, raw: true });
  assert.equal(duplicate.status, 409);
  const large = seal(Buffer.alloc(4096), key, { accountId: user.accountId, objectId: newId() });
  assert.equal((await call(`/v1/objects/${newId()}`, {
    method: 'PUT', token: user.token, body: large, raw: true,
  })).status, 413);
  assert.equal((await call('/v1/auth/usage', { token: user.token })).data.bytes, envelope.length);
  assert.equal((await id.audit.verify()).valid, true);
  assert.equal((await call(`/v1/objects/${objectId}`, { method: 'DELETE', token: user.token })).data.deleted, true);
  assert.equal((await call(`/v1/objects/${objectId}`, { token: user.token })).status, 404);
});

test('cross-account HTTP access cannot read, overwrite or delete another tenant object', async t => {
  const { call, createVerifiedAccount } = await fixture(t);
  const alice = await createVerifiedAccount('alice@example.test');
  const bob = await createVerifiedAccount('bob@example.test');
  const objectId = newId();
  const keyA = generateKey(), keyB = generateKey();
  const scopeA = { accountId: alice.accountId, objectId }, scopeB = { accountId: bob.accountId, objectId };
  const envelopeA = seal(Buffer.from('alice confidential'), keyA, scopeA);
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', token: alice.token, body: envelopeA, raw: true,
  })).status, 201);

  assert.equal((await call(`/v1/objects/${objectId}`, { token: bob.token })).status, 404);
  assert.equal((await call(`/v1/objects/${objectId}`, { method: 'DELETE', token: bob.token })).status, 200);
  assert.equal((await call(`/v1/objects/${objectId}`, { method: 'DELETE', token: bob.token })).data.deleted, false);
  const envelopeB = seal(Buffer.from('bob data'), keyB, scopeB);
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', token: bob.token, body: envelopeB, raw: true,
  })).status, 201);
  const aliceRead = await call(`/v1/objects/${objectId}`, { token: alice.token });
  assert.deepEqual(unseal(aliceRead.data, keyA, scopeA), Buffer.from('alice confidential'));
  assert.throws(() => unseal(envelopeB, keyA, scopeA));
  assert.equal((await call(`/v1/objects/${objectId}`, { method: 'DELETE', token: bob.token })).data.deleted, true);
  assert.equal((await call(`/v1/objects/${objectId}`, { token: alice.token })).status, 200);
});

test('cookie sessions enforce CSRF and Origin; device revocation invalidates bound sessions', async t => {
  const { call, origin, id } = await fixture(t);
  const email = 'cookie@example.test';
  const registered = await call('/v1/auth/register', { method: 'POST', body: { email, password: PASSWORD } });
  const code = id.outbox.list({ destination: email }).at(-1).code;
  await call('/v1/auth/verify-email', {
    method: 'POST', body: { challengeId: registered.data.verificationChallengeId, code },
  });
  const login = await call('/v1/auth/login', { method: 'POST', body: { email, password: PASSWORD, deviceLabel: 'browser' } });
  assert.equal(login.status, 200);
  const cookie = login.headers.get('set-cookie').split(';')[0];
  assert.match(cookie, /^kinetik_id=[a-f0-9]{64}$/);
  assert.match(login.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
  const csrf = login.data.csrfToken;

  assert.equal((await call('/v1/auth/me', { cookie })).status, 200);
  assert.equal((await call('/v1/auth/devices', { method: 'GET', cookie })).status, 200);
  const objectId = newId();
  const envelope = seal(Buffer.from('x'), generateKey(), { accountId: login.data.accountId, objectId });
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', cookie, csrf: 'wrong', body: envelope, raw: true,
  })).status, 403);
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', cookie, csrf, headers: { origin: 'https://evil.example' }, body: envelope, raw: true,
  })).status, 403);
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', cookie, csrf, headers: { origin }, body: envelope, raw: true,
  })).status, 201);
  assert.equal((await call(`/v1/auth/devices/${login.data.deviceId}`, {
    method: 'DELETE', cookie, csrf,
  })).data.sessionsRevoked, 1);
  assert.equal((await call('/v1/auth/me', { cookie })).status, 401);
});

test('separate administrator login requires MFA, RBAC denies data access', async t => {
  const { call, createVerifiedAccount, createActiveAdmin, id } = await fixture(t);
  const viewer = await id.admins.provision({ email: 'viewer@example.test', password: PASSWORD, role: 'service-viewer' });
  await assert.rejects(id.admins.authenticate({ email: 'viewer@example.test', password: PASSWORD }), err => err.code === 'MFA_REQUIRED');
  await id.admins.confirmMfa({ adminId: viewer.adminId, totpCode: totpCode(viewer.secret) });
  const viewerLogin = await call('/v1/admin/login', {
    method: 'POST',
    body: { email: 'viewer@example.test', password: PASSWORD, totpCode: totpCode(viewer.secret) },
    headers: { 'x-kinetik-session': 'bearer' },
  });
  assert.equal(viewerLogin.status, 200);
  assert.equal((await call('/v1/admin/accounts', { token: viewerLogin.data.token })).status, 403);
  assert.equal((await call('/v1/admin/health', { token: viewerLogin.data.token })).data.auditChain.valid, true);

  const admin = await createActiveAdmin({ email: 'root@example.test' });
  const user = await createVerifiedAccount('subject@example.test');
  const objectId = newId();
  const envelope = seal(Buffer.from('private'), generateKey(), { accountId: user.accountId, objectId });
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', token: user.token, body: envelope, raw: true,
  })).status, 201);
  assert.equal((await call('/v1/admin/accounts', { token: admin.token })).status, 200);
  assert.equal((await call(`/v1/admin/devices/${user.accountId}`, { token: admin.token })).status, 200);
  assert.equal((await call(`/v1/objects/${objectId}`, { token: admin.token })).status, 401);
  assert.equal((await call('/v1/admin/objects', { token: admin.token })).status, 404);
  assert.equal((await call(`/v1/admin/accounts/${user.accountId}/disable`, {
    method: 'POST', token: admin.token,
  })).status, 200);
  assert.equal((await call('/v1/auth/me', { token: user.token })).status, 401);
  assert.equal((await call('/v1/admin/audit', { token: admin.token })).status, 200);
  const auditText = JSON.stringify((await call('/v1/admin/audit', { token: admin.token })).data);
  assert.equal(auditText.includes(PASSWORD), false);
  assert.equal(auditText.includes(user.token), false);
});

test('HTTP account recovery resets credentials and invalidates active sessions', async t => {
  const { call, createVerifiedAccount, id } = await fixture(t);
  const email = 'recover@example.test';
  const user = await createVerifiedAccount(email);
  assert.equal((await call('/v1/auth/me', { token: user.token })).status, 200);
  const start = await call('/v1/auth/recovery/start', { method: 'POST', body: { email } });
  assert.equal(start.status, 202);
  const challenge = id.outbox.list({ kind: 'account_recovery', destination: email }).at(-1);
  const complete = await call('/v1/auth/recovery/complete', {
    method: 'POST', body: { challengeId: start.data.challengeId, code: challenge.code, newPassword: 'another-strong-password-7!' },
  });
  assert.equal(complete.status, 200);
  assert.equal((await call('/v1/auth/me', { token: user.token })).status, 401);
  assert.equal((await call('/v1/auth/login', {
    method: 'POST', body: { email, password: PASSWORD }, headers: { 'x-kinetik-session': 'bearer' },
  })).status, 401);
  assert.equal((await call('/v1/auth/login', {
    method: 'POST', body: { email, password: 'another-strong-password-7!' }, headers: { 'x-kinetik-session': 'bearer' },
  })).status, 200);
});

test('HTTP OIDC PKCE flow issues verifiable ID tokens and rejects PKCE or code replay', async t => {
  const { call, createVerifiedAccount, origin } = await fixture(t);
  const user = await createVerifiedAccount('oidc-http@example.test');
  const client = new OidcClient({
    issuer: `${origin}/v1/oidc`,
    clientId: 'kinetik-id-dev-client',
    redirectUri: 'http://127.0.0.1:3007/callback',
    allowInsecureHttp: true,
  });
  const request = await client.createAuthorizationRequest();
  const authorize = await call('/v1/oidc/authorize', {
    method: 'POST',
    body: {
      client_id: 'kinetik-id-dev-client',
      redirect_uri: 'http://127.0.0.1:3007/callback',
      response_type: 'code',
      scope: 'openid email',
      state: request.state,
      nonce: request.nonce,
      code_challenge: new URL(request.url).searchParams.get('code_challenge'),
      code_challenge_method: 'S256',
      email: 'oidc-http@example.test',
      password: PASSWORD,
    },
  });
  assert.equal(authorize.status, 200);
  const code = new URL(authorize.data.redirectTo).searchParams.get('code');
  const form = (extra = {}) => new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: 'http://127.0.0.1:3007/callback',
    client_id: 'kinetik-id-dev-client',
    code_verifier: request.codeVerifier,
    ...extra,
  }).toString();

  const badPkce = await call('/v1/oidc/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ code_verifier: 'a'.repeat(64) }), raw: true,
  });
  assert.equal(badPkce.status, 401);
  const token = await call('/v1/oidc/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form(), raw: true,
  });
  assert.equal(token.status, 200);
  const claims = await client.verifyIdToken(token.data.id_token, { nonce: request.nonce });
  assert.equal(claims.sub, user.accountId);
  const userinfo = await call('/v1/oidc/userinfo', { token: token.data.access_token });
  assert.equal(userinfo.data.sub, user.accountId);
  const replay = await call('/v1/oidc/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form(), raw: true,
  });
  assert.equal(replay.status, 401);
});
