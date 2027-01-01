import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, readFile, utimes, writeFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKinetikId } from '../src/kinetik-id/index.js';
import { createKinetikIdServer } from '../src/kinetik-id/http-server.js';
import { totpCode } from '../src/kinetik-id/totp.js';
import { generateKey, seal } from '../src/envelope.js';
import { newId } from '../src/identity.js';

const PASSWORD = 'correct-horse-battery-staple-42!';

async function fixture(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'kinetik-control-test-'));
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

  async function createVerifiedAccount(email, deviceLabel = 'control-device') {
    const registered = await call('/v1/auth/register', { method: 'POST', body: { email, password: PASSWORD } });
    assert.equal(registered.status, 202);
    const code = id.outbox.list({ destination: email }).at(-1).code;
    assert.equal((await call('/v1/auth/verify-email', {
      method: 'POST', body: { challengeId: registered.data.verificationChallengeId, code },
    })).status, 200);
    const login = await call('/v1/auth/login', {
      method: 'POST', body: { email, password: PASSWORD, deviceLabel },
      headers: { 'x-kinetik-session': 'bearer' },
    });
    assert.equal(login.status, 200);
    return { accountId: login.data.accountId, token: login.data.token, deviceId: login.data.deviceId, csrfToken: login.data.csrfToken };
  }

  async function createActiveAdmin({ email, role = 'security-admin', password = PASSWORD } = {}) {
    const provisioned = await id.admins.provision({ email, password, role });
    const codes = await id.admins.confirmMfa({ adminId: provisioned.adminId, totpCode: totpCode(provisioned.secret) });
    const login = await call('/v1/admin/login', {
      method: 'POST', body: { email, password, totpCode: totpCode(provisioned.secret) },
      headers: { 'x-kinetik-session': 'bearer' },
    });
    assert.equal(login.status, 200);
    return { ...provisioned, recoveryCodes: codes.recoveryCodes, token: login.data.token, adminId: login.data.accountId, csrfToken: login.data.csrfToken };
  }

  return { root, id, api, origin, call, createVerifiedAccount, createActiveAdmin };
}

function assertNoSecrets(payload, secrets) {
  const text = JSON.stringify(payload);
  for (const secret of secrets) {
    if (secret) assert.equal(text.includes(secret), false, `Secret leaked in response: ${secret.slice(0, 8)}…`);
  }
}

test('control plane exposes real operational totals, analytics and settings without secrets', async t => {
  const { root, id, call, createVerifiedAccount, createActiveAdmin } = await fixture(t, { quotaBytes: 8192 });
  const admin = await createActiveAdmin({ email: 'control@example.test' });
  const user = await createVerifiedAccount('tenant@example.test');
  const objectId = newId();
  const secretPlaintext = 'synthetic-private-file-contents';
  const key = generateKey();
  const envelope = seal(Buffer.from(secretPlaintext), key, { accountId: user.accountId, objectId });
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', token: user.token, body: envelope, raw: true,
  })).status, 201);

  const overview = await call('/v1/admin/overview', { token: admin.token });
  assert.equal(overview.status, 200);
  assert.equal(overview.data.totals.accounts, 1);
  assert.equal(overview.data.totals.activeAccounts, 1);
  assert.equal(overview.data.totals.storageObjects, 1);
  assert.equal(overview.data.totals.storageBytes, envelope.length);
  assert.equal(overview.data.totals.activeUserSessions, 1);
  assert.equal(overview.data.totals.activeAdminSessions, 1);
  assert.equal(overview.data.totals.auditChainValid, true);

  const accounts = await call('/v1/admin/accounts', { token: admin.token });
  assert.equal(accounts.status, 200);
  assert.equal(accounts.data.total, 1);
  assert.equal(accounts.data.accounts[0].usageBytes, envelope.length);
  assert.equal(accounts.data.accounts[0].deviceCount, 1);
  assert.equal(accounts.data.accounts[0].activeSessions, 1);

  const detail = await call(`/v1/admin/accounts/${user.accountId}`, { token: admin.token });
  assert.equal(detail.status, 200);
  assert.equal(detail.data.devices.length, 1);
  assert.equal(detail.data.sessions.length, 1);
  assert.equal(detail.data.storage.usageBytes, envelope.length);

  const storage = await call('/v1/admin/storage', { token: admin.token });
  assert.equal(storage.status, 200);
  assert.equal(storage.data.accounts.length, 1);
  assert.equal(storage.data.accounts[0].objectCount, 1);
  assert.equal(storage.data.accounts[0].objectKinds.unmanaged, 1);
  assert.equal(storage.data.totals.usageBytes, envelope.length);

  const devices = await call('/v1/admin/devices', { token: admin.token });
  assert.equal(devices.status, 200);
  assert.equal(devices.data.devices[0].activeSessions, 1);

  const sessions = await call('/v1/admin/sessions', { token: admin.token });
  assert.equal(sessions.status, 200);
  assert.equal(sessions.data.sessions.filter(s => s.realm === 'user').length, 1);
  assert.equal(sessions.data.sessions.filter(s => s.realm === 'admin').length, 1);
  assert.equal(JSON.stringify(sessions.data).includes(admin.token), false);
  assert.equal(JSON.stringify(sessions.data).includes(user.token), false);
  assert.equal(JSON.stringify(sessions.data).includes(user.csrfToken), false);

  const security = await call('/v1/admin/security', { token: admin.token });
  assert.equal(security.status, 200);
  assert.equal(security.data.posture.mandatoryAdminMfa, true);
  assert.equal(security.data.posture.userMfaEnrolled, 0);
  assert.equal(security.data.administrators.length, 1);

  const settings = await call('/v1/admin/settings', { token: admin.token });
  assert.equal(settings.status, 200);
  assert.equal(settings.data.environment, 'development');
  assert.equal(settings.data.limits.systemQuotaBytes, 8192);
  assert.equal(settings.data.securityPolicy.mandatoryAdminMfa, true);

  const health = await call('/v1/admin/health', { token: admin.token });
  assert.equal(health.status, 200);
  assert.equal(health.data.status, 'ok');
  assert.equal(health.data.auditChain.valid, true);

  const stateFiles = await Promise.all([
    readFile(join(root, 'state', 'accounts.json'), 'utf8'),
    readFile(join(root, 'state', 'admins.json'), 'utf8'),
    readFile(join(root, 'state', 'drive.json'), 'utf8'),
    readFile(join(root, 'state', 'audit.ndjson'), 'utf8'),
  ]);
  const responseSecrets = [PASSWORD, user.token, admin.token, user.csrfToken, admin.csrfToken,
    secretPlaintext, key.toString('hex'), admin.secret];
  assertNoSecrets([
    overview.data, accounts.data, detail.data, storage.data, devices.data,
    sessions.data, security.data, settings.data, health.data,
  ], responseSecrets);
  // Raw development state must never contain user plaintext, passwords or live tokens.
  // (The admin TOTP secret is stored locally to verify mandatory MFA in development.)
  assertNoSecrets(stateFiles, [PASSWORD, user.token, admin.token, user.csrfToken, admin.csrfToken,
    secretPlaintext, key.toString('hex')]);
});

test('deny-by-default RBAC blocks privilege escalation and records denials', async t => {
  const { call, createVerifiedAccount, createActiveAdmin, id } = await fixture(t);
  const viewer = await id.admins.provision({ email: 'viewer@example.test', password: PASSWORD, role: 'service-viewer' });
  await assert.rejects(id.admins.authenticate({ email: 'viewer@example.test', password: PASSWORD }), err => err.code === 'MFA_REQUIRED');
  await id.admins.confirmMfa({ adminId: viewer.adminId, totpCode: totpCode(viewer.secret) });
  const viewerLogin = await call('/v1/admin/login', {
    method: 'POST', body: { email: 'viewer@example.test', password: PASSWORD, totpCode: totpCode(viewer.secret) },
    headers: { 'x-kinetik-session': 'bearer' },
  });
  const token = viewerLogin.data.token;
  const viewerMe = await call('/v1/admin/me', { token });
  assert.equal(viewerMe.status, 200);
  assert.deepEqual(viewerMe.data.permissions, ['service:health:read', 'audit:read']);
  const user = await createVerifiedAccount('viewer-target@example.test');

  assert.equal((await call('/v1/admin/overview', { token })).status, 200);
  assert.equal((await call('/v1/admin/health', { token })).status, 200);
  assert.equal((await call('/v1/admin/settings', { token })).status, 200);
  assert.equal((await call('/v1/admin/audit', { token })).status, 200);

  for (const [method, path, body] of [
    ['GET', '/v1/admin/accounts'],
    ['GET', `/v1/admin/accounts/${user.accountId}`],
    ['GET', '/v1/admin/storage'],
    ['GET', '/v1/admin/devices'],
    ['GET', '/v1/admin/sessions'],
    ['GET', '/v1/admin/security'],
    ['GET', '/v1/admin/admins'],
    ['POST', `/v1/admin/accounts/${user.accountId}/disable`],
    ['POST', `/v1/admin/accounts/${user.accountId}/enable`],
    ['POST', `/v1/admin/accounts/${user.accountId}/quota`, { quotaBytes: 1024 }],
    ['POST', `/v1/admin/accounts/${user.accountId}/sessions/revoke`],
    ['POST', '/v1/admin/sessions/revoke-user-all'],
    ['POST', '/v1/admin/maintenance/reconcile'],
  ]) {
    assert.equal((await call(path, { method, token, body })).status, 403, `${method} ${path} must be denied`);
  }
  const operator = await createActiveAdmin({ email: 'operator@example.test', role: 'account-operator' });
  const operatorMe = await call('/v1/admin/me', { token: operator.token });
  assert.equal(operatorMe.status, 200);
  assert.equal(operatorMe.data.permissions.includes('audit:read'), false);
  assert.equal(operatorMe.data.permissions.includes('accounts:read'), true);
  assert.equal((await call('/v1/admin/accounts', { token: operator.token })).status, 200);
  assert.equal((await call('/v1/admin/security', { token: operator.token })).status, 403);
  assert.equal((await call('/v1/admin/audit', { token: operator.token })).status, 403);

  const denials = await call('/v1/admin/audit?action=admin.permission_denied', {
    token: (await createActiveAdmin({ email: 'auditor@example.test' })).token,
  });
  assert.equal(denials.status, 200);
  assert.ok(denials.data.entries.length >= 10);
});

test('user and administrator realms are isolated; admin cannot access user storage', async t => {
  const { call, createVerifiedAccount, createActiveAdmin } = await fixture(t);
  const admin = await createActiveAdmin({ email: 'realm-admin@example.test' });
  const user = await createVerifiedAccount('realm-user@example.test');
  const objectId = newId();
  const envelope = seal(Buffer.from('tenant-only'), generateKey(), { accountId: user.accountId, objectId });
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', token: user.token, body: envelope, raw: true,
  })).status, 201);

  // Admin bearer/cookie tokens cannot act as user storage or Drive sessions.
  assert.equal((await call(`/v1/objects/${objectId}`, { token: admin.token })).status, 401);
  assert.equal((await call('/v1/drive/state', { token: admin.token })).status, 401);
  assert.equal((await call('/v1/auth/me', { token: admin.token })).status, 401);
  assert.equal((await call(`/v1/admin/accounts/${user.accountId}`, { token: user.token })).status, 401);
  assert.equal((await call('/v1/admin/health', { token: user.token })).status, 401);
  assert.equal((await call('/v1/admin/objects', { token: admin.token })).status, 404);

  // A user cookie never authenticates an admin realm request.
  const userCookie = `kinetik_id=${user.token}`;
  assert.equal((await call('/v1/admin/overview', { cookie: userCookie })).status, 401);
  const adminCookie = `kinetik_admin=${admin.token}`;
  assert.equal((await call('/v1/auth/usage', { cookie: adminCookie })).status, 401);
  assert.equal((await call('/v1/admin/overview', { cookie: adminCookie })).status, 200);
});

test('administrator cookie sessions enforce CSRF and Origin on state changes', async t => {
  const { call, id, createVerifiedAccount } = await fixture(t);
  const provisioned = await id.admins.provision({ email: 'csrf-admin@example.test', password: PASSWORD, role: 'security-admin' });
  await id.admins.confirmMfa({ adminId: provisioned.adminId, totpCode: totpCode(provisioned.secret) });
  const login = await call('/v1/admin/login', {
    method: 'POST', body: { email: 'csrf-admin@example.test', password: PASSWORD, totpCode: totpCode(provisioned.secret) },
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get('set-cookie')?.split(';')[0];
  assert.ok(cookie?.startsWith('kinetik_admin='));
  const csrf = login.data.csrfToken;
  const user = await createVerifiedAccount('csrf-target@example.test');

  assert.equal((await call(`/v1/admin/accounts/${user.accountId}/disable`, { method: 'POST', cookie })).status, 403);
  assert.equal((await call(`/v1/admin/accounts/${user.accountId}/disable`, {
    method: 'POST', cookie, csrf: 'wrong', headers: { origin: 'http://127.0.0.1:9999' },
  })).status, 403);
  assert.equal((await call(`/v1/admin/accounts/${user.accountId}/disable`, {
    method: 'POST', cookie, csrf, headers: { origin: 'https://attacker.example' },
  })).status, 403);
  const me = await call('/v1/admin/me', { cookie });
  assert.equal(me.status, 200);
  assert.equal(me.data.mfa, true);
  assert.equal(me.data.csrfToken, csrf);
  assert.ok(Array.isArray(me.data.permissions));
  assert.equal((await call(`/v1/admin/accounts/${user.accountId}/disable`, {
    method: 'POST', cookie, csrf: me.data.csrfToken,
  })).status, 200);
  assert.equal((await call('/v1/admin/logout', { method: 'POST', cookie, csrf: me.data.csrfToken })).status, 200);
  assert.equal((await call('/v1/admin/me', { cookie })).status, 401);
});

test('destructive control operations, quota enforcement and searchable audit work end to end', async t => {
  const { call, createVerifiedAccount, createActiveAdmin } = await fixture(t, { quotaBytes: 4096 });
  const admin = await createActiveAdmin({ email: 'destructive@example.test' });
  const user = await createVerifiedAccount('destructive-user@example.test', 'primary-phone');
  const secondLogin = await call('/v1/auth/login', {
    method: 'POST', body: { email: 'destructive-user@example.test', password: PASSWORD, deviceLabel: 'secondary-laptop' },
    headers: { 'x-kinetik-session': 'bearer' },
  });
  assert.equal(secondLogin.status, 200);

  // Quota ceiling enforced from admin update.
  const quota = await call(`/v1/admin/accounts/${user.accountId}/quota`, {
    method: 'POST', token: admin.token, body: { quotaBytes: 512 },
  });
  assert.equal(quota.status, 200);
  assert.equal(quota.data.quotaBytes, 512);
  const objectId = newId();
  const tooLarge = seal(Buffer.alloc(600), generateKey(), { accountId: user.accountId, objectId });
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', token: user.token, body: tooLarge, raw: true,
  })).status, 413);

  // Bound device revocation tears down matching sessions only.
  const revoked = await call(`/v1/admin/accounts/${user.accountId}/devices/${secondLogin.data.deviceId}/revoke`, {
    method: 'POST', token: admin.token,
  });
  assert.equal(revoked.status, 200);
  assert.equal(revoked.data.sessionsRevoked, 1);
  assert.equal((await call('/v1/auth/me', { token: secondLogin.data.token })).status, 401);
  assert.equal((await call('/v1/auth/me', { token: user.token })).status, 200);

  // Account-level session revocation, then disable + enable.
  const sessions = await call(`/v1/admin/accounts/${user.accountId}/sessions/revoke`, {
    method: 'POST', token: admin.token,
  });
  assert.equal(sessions.data.revoked, 1);
  assert.equal((await call('/v1/auth/me', { token: user.token })).status, 401);
  assert.equal((await call(`/v1/admin/accounts/${user.accountId}/disable`, {
    method: 'POST', token: admin.token,
  })).status, 200);
  assert.equal((await call(`/v1/admin/accounts/${user.accountId}/enable`, {
    method: 'POST', token: admin.token,
  })).status, 200);

  // Global user session revocation leaves admin session intact.
  const relogin = await call('/v1/auth/login', {
    method: 'POST', body: { email: 'destructive-user@example.test', password: PASSWORD, deviceLabel: 'third-device' },
    headers: { 'x-kinetik-session': 'bearer' },
  });
  assert.equal(relogin.status, 200);
  const global = await call('/v1/admin/sessions/revoke-user-all', { method: 'POST', token: admin.token });
  assert.equal(global.status, 200);
  assert.equal(global.data.revoked, 1);
  assert.equal((await call('/v1/auth/me', { token: relogin.data.token })).status, 401);
  assert.equal((await call('/v1/admin/me', { token: admin.token })).status, 200);

  const searched = await call('/v1/admin/audit?action=session.revoked&realm=admin&limit=100', { token: admin.token });
  assert.equal(searched.status, 200);
  assert.ok(searched.data.entries.length >= 3);
  assert.equal(searched.data.chain.valid, true);
  const byActor = await call(`/v1/admin/audit?search=${encodeURIComponent(user.accountId)}`, { token: admin.token });
  assert.ok(byActor.data.entries.length > 0);
});

test('input validation rejects malformed identifiers, quotas and audit filters', async t => {
  const { call, createVerifiedAccount, createActiveAdmin } = await fixture(t);
  const admin = await createActiveAdmin({ email: 'validate@example.test' });
  const user = await createVerifiedAccount('validate-user@example.test');
  for (const path of [
    '/v1/admin/accounts/not-hex',
    '/v1/admin/accounts/../state',
    `/v1/admin/accounts/${user.accountId}/devices/nope/revoke`,
  ]) {
    assert.equal((await call(path, { token: admin.token })).status, 404, path);
    assert.equal((await call(path, { method: 'POST', token: admin.token })).status, 404, path);
  }
  for (const quotaBytes of [-1, 0, 255, 1.5, '1024', 1073741825, null]) {
    assert.equal((await call(`/v1/admin/accounts/${user.accountId}/quota`, {
      method: 'POST', token: admin.token, body: { quotaBytes },
    })).status, 400, `quota ${String(quotaBytes)}`);
  }
  for (const query of ['limit=0', 'limit=1001', 'limit=abc', 'realm=root', 'search=' + 'x'.repeat(129)]) {
    assert.equal((await call(`/v1/admin/audit?${query}`, { token: admin.token })).status, 400, query);
  }
  assert.equal((await call('/v1/admin/sessions?realm=root', { token: admin.token })).status, 400);
  assert.equal((await call('/v1/admin/accounts?status=weird', { token: admin.token })).status, 400);
  assert.equal((await call('/v1/admin/accounts?limit=9999', { token: admin.token })).status, 400);
  // Wrong device/account pairing cannot revoke a device.
  assert.equal((await call(`/v1/admin/accounts/${newId()}/devices/${user.deviceId}/revoke`, {
    method: 'POST', token: admin.token,
  })).status, 404);
});

test('local crash recovery reconciles stale temps, cached usage and Drive control metadata', async t => {
  const { root, id, call, createVerifiedAccount, createActiveAdmin } = await fixture(t);
  const admin = await createActiveAdmin({ email: 'reconcile@example.test' });
  const user = await createVerifiedAccount('reconcile-user@example.test');
  const objectId = newId();
  const envelope = seal(Buffer.from('crash-recovery-content'), generateKey(), { accountId: user.accountId, objectId });
  assert.equal((await call(`/v1/objects/${objectId}`, {
    method: 'PUT', token: user.token, body: envelope, raw: true,
  })).status, 201);

  // Simulate a crash leaving a stale temp file, drifted usage cache and stale ledger entry.
  const accountDir = join(root, 'objects', user.accountId);
  const staleTemp = join(accountDir, `.${newId()}.tmp`);
  await writeFile(staleTemp, Buffer.from('incomplete'));
  const old = Date.now() - 10 * 60 * 1000;
  await utimes(staleTemp, new Date(old), new Date(old));
  await id.stores.usageStore.update(state => { state.usage[user.accountId] = 999999; });
  await id.stores.driveStore.update(state => {
    state.objects ??= {};
    state.objects[user.accountId] ??= {};
    state.objects[user.accountId][newId()] = { kind: 'file_version', createdAt: Date.now() };
  });

  const result = await call('/v1/admin/maintenance/reconcile', { method: 'POST', token: admin.token });
  assert.equal(result.status, 200);
  assert.equal(result.data.storage.cleanedTemps, 1);
  assert.ok(result.data.drive.repairedEntries >= 1);
  assert.equal(result.data.auditChain.valid, true);
  assert.equal((await id.stores.usageStore.read(state => state.usage[user.accountId])), envelope.length);
  await assert.rejects(readFile(staleTemp), { code: 'ENOENT' });

  const usage = await call('/v1/auth/usage', { token: user.token });
  assert.equal(usage.status, 200);
  assert.equal(usage.data.bytes, envelope.length);
  assert.equal(usage.data.objects, 1);
});

test('admin console assets serve from same origin with strict CSP and no client token storage', async t => {
  const { root, id, api } = await fixture(t);
  const adminDashboardDir = join(root, 'admin-build');
  await mkdir(adminDashboardDir, { recursive: true });
  await writeFile(join(adminDashboardDir, 'index.html'), '<html><body>KINETIK CONTROL</body></html>');
  await writeFile(join(adminDashboardDir, 'app.js'), 'console.log("control");');
  const apiWithUi = createKinetikIdServer(id, { host: '127.0.0.1', port: 0, adminDashboardDir });
  const { origin } = await apiWithUi.start();
  t.after(() => apiWithUi.close());

  const page = await fetch(origin + '/control');
  assert.equal(page.status, 200);
  assert.match(await page.text(), /KINETIK CONTROL/);
  assert.match(page.headers.get('content-security-policy') ?? '', /default-src 'self'/);
  assert.equal(page.headers.get('x-frame-options'), 'DENY');
  assert.equal((await fetch(origin + '/control/app.js')).status, 200);
  assert.equal((await fetch(origin + '/control/../../state/admins.json')).status, 404);

  // Automated UI regression guards on the real admin-ui source.
  const uiDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'admin-ui', 'src');
  const sources = await Promise.all(['App.tsx', 'sections.tsx', 'api.ts'].map(
    file => readFile(join(uiDir, file), 'utf8')
  ));
  const code = sources.join('\n');
  assert.equal(/localStorage|sessionStorage/.test(code), false, 'Admin UI must not persist tokens in browser storage');
  assert.equal(/Math\.random/.test(code), false, 'Admin UI must not fabricate operational metrics');
  assert.equal(/x-kinetik-csrf/.test(code), true, 'Admin UI must send CSRF header');
  assert.equal(/confirm\(/.test(code), true, 'Admin UI must confirm destructive operations');
  assert.equal(api.origin.startsWith('http://127.0.0.1:'), true);
});
