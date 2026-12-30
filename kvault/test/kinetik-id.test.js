import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createKinetikId, ALL_ADMIN_PERMISSIONS, ADMIN_ROLES, hasPermission, totpAt, totpCode,
  verifyTotp, hashPassword, verifyPassword, IdentityError } from '../src/kinetik-id/index.js';
import { OidcClient } from '../src/kinetik-id/oidc.js';
import { generateKey, seal, unseal } from '../src/envelope.js';
import { newId } from '../src/identity.js';

const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // RFC 6238 ASCII "12345678901234567890"
const PASSWORD = 'correct-horse-battery-staple-42!';

async function fixture(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'kinetik-id-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const id = await createKinetikId({
    dataDir: join(root, 'state'),
    objectRoot: join(root, 'objects'),
    ...options,
  });
  return { root, id };
}

async function registerAndVerify(id, email, password = PASSWORD) {
  const { accountId, verificationChallengeId } = await id.accounts.register({ email, password });
  const message = id.outbox.list({ destination: email }).at(-1);
  assert.ok(message, 'verification challenge delivered to local development outbox');
  await id.accounts.verifyEmail({ challengeId: verificationChallengeId, code: message.code });
  return accountId;
}

test('scrypt password hashing rejects weak inputs and verifies honestly', async () => {
  const encoded = await hashPassword(PASSWORD);
  assert.match(encoded, /^scrypt\$16384\$8\$1\$[a-f0-9]{32}\$[a-f0-9]{64}$/);
  assert.notEqual(encoded, await hashPassword(PASSWORD));
  assert.equal(await verifyPassword(PASSWORD, encoded), true);
  assert.equal(await verifyPassword('wrong-password-entirely', encoded), false);
  assert.equal(await verifyPassword(PASSWORD, 'bogus'), false);
  await assert.rejects(hashPassword('short'), RangeError);
  await assert.rejects(hashPassword('x'.repeat(1025)), RangeError);
});

test('TOTP matches RFC 6238 vectors and enforces replay window', () => {
  assert.equal(totpAt(RFC_SECRET, 1, { digits: 8 }), '94287082');
  assert.equal(totpAt(RFC_SECRET, 1), '287082');
  assert.equal(totpAt(RFC_SECRET, 37_037_036, { digits: 8 }), '07081804');
  assert.equal(totpAt(RFC_SECRET, 37_037_036), '081804');
  const time = 30 * 1000;
  assert.equal(verifyTotp(RFC_SECRET, '287082', { time }), true);
  assert.equal(verifyTotp(RFC_SECRET, '000000', { time }), false);
  assert.equal(verifyTotp(RFC_SECRET, '287082', { time: time + 30_000 }), true);
  assert.equal(verifyTotp(RFC_SECRET, '287082', { time: time + 180_000 }), false);
  assert.equal(verifyTotp(RFC_SECRET, '28708', { time }), false);
});

test('administrator RBAC is deny-by-default and excludes all data-plane permissions', () => {
  assert.equal(hasPermission('service-viewer', 'audit:read'), true);
  assert.equal(hasPermission('service-viewer', 'accounts:read'), false);
  assert.equal(hasPermission('unknown', 'audit:read'), false);
  assert.equal(hasPermission('security-admin', 'object:read'), false);
  assert.equal(hasPermission('security-admin', 'session:issue'), false);
  for (const permission of ALL_ADMIN_PERMISSIONS) {
    assert.doesNotMatch(permission, /object|file|plaintext|ciphertext|decrypt|key|storage|session:issue/i);
  }
  assert.ok(Object.keys(ADMIN_ROLES).length >= 2);
});

test('registration requires real email verification before authentication', async t => {
  const { id } = await fixture(t);
  const email = 'alice@example.test';
  const { accountId, verificationChallengeId } = await id.accounts.register({ email, password: PASSWORD });
  await assert.rejects(id.accounts.authenticate({ email, password: PASSWORD }), /not active or verified/i);
  await assert.rejects(id.accounts.verifyEmail({ challengeId: verificationChallengeId, code: '0000000000000000' }),
    /invalid or expired/i);
  const message = id.outbox.list({ destination: email }).at(-1);
  const verified = await id.accounts.verifyEmail({ challengeId: verificationChallengeId, code: message.code });
  assert.deepEqual(verified, { accountId, verified: true });
  await assert.rejects(id.accounts.verifyEmail({ challengeId: verificationChallengeId, code: message.code }),
    /invalid or expired/i);
  const auth = await id.accounts.authenticate({ email, password: PASSWORD });
  assert.equal(auth.accountId, accountId);
  assert.equal(auth.mfaEnabled, false);
});

test('account MFA enrollment, TOTP login, single-use recovery codes and full recovery', async t => {
  const { id } = await fixture(t);
  const email = 'bob@example.test';
  const accountId = await registerAndVerify(id, email);
  const { secret, otpauthUri } = await id.accounts.startMfaEnrollment(accountId);
  assert.match(otpauthUri, /^otpauth:\/\/totp\//);
  const { recoveryCodes } = await id.accounts.confirmMfaEnrollment(accountId, { totpCode: totpCode(secret) });
  assert.equal(recoveryCodes.length, 8);

  await assert.rejects(id.accounts.authenticate({ email, password: PASSWORD }), err => err.code === 'MFA_REQUIRED');
  await assert.rejects(id.accounts.authenticate({ email, password: PASSWORD, totpCode: '000000' }),
    err => err.code === 'MFA_REQUIRED');
  assert.equal((await id.accounts.authenticate({ email, password: PASSWORD, totpCode: totpCode(secret) })).accountId, accountId);
  assert.equal((await id.accounts.authenticate({ email, password: PASSWORD, recoveryCode: recoveryCodes[0] })).accountId, accountId);
  await assert.rejects(id.accounts.authenticate({ email, password: PASSWORD, recoveryCode: recoveryCodes[0] }),
    err => err.code === 'MFA_REQUIRED');

  const device = await id.devices.register(accountId, { label: 'laptop' });
  const session = await id.userSessions.issue(accountId, { deviceId: device.deviceId, realm: 'user' });
  const start = await id.accounts.beginRecovery({ email });
  const challenge = id.outbox.list({ kind: 'account_recovery', destination: email }).at(-1);
  const recovered = await id.accounts.completeRecovery({
    challengeId: start.challengeId, code: challenge.code, newPassword: 'new-strong-password-99!',
  });
  assert.equal(recovered.accountId, accountId);
  assert.equal(recovered.mfaResetRequired, true);
  assert.equal(id.userSessions.revoke(session.token), false, 'recovery revokes all existing sessions');
  await assert.rejects(id.devices.assertActive(accountId, device.deviceId), /revoked/i);
  await assert.rejects(id.accounts.authenticate({ email, password: PASSWORD }), /Invalid credentials/);
  assert.equal((await id.accounts.authenticate({ email, password: 'new-strong-password-99!' })).accountId, accountId);
});

test('device revocation invalidates only sessions bound to that device', async t => {
  const { id } = await fixture(t);
  const accountId = await registerAndVerify(id, 'carol@example.test');
  const one = await id.devices.register(accountId, { label: 'phone' });
  const two = await id.devices.register(accountId, { label: 'desktop' });
  const s1 = await id.userSessions.issue(accountId, { deviceId: one.deviceId, realm: 'user' });
  const s2 = await id.userSessions.issue(accountId, { deviceId: two.deviceId, realm: 'user' });
  assert.equal(await id.devices.revoke(accountId, one.deviceId), true);
  assert.equal(await id.userSessions.revokeDevice(accountId, one.deviceId), 1);
  await assert.rejects(id.userSessions.authenticate(s1.token, { realm: 'user' }), err => err.code === 'UNAUTHENTICATED');
  assert.equal((await id.userSessions.authenticate(s2.token, { realm: 'user' })).accountId, accountId);
  assert.equal((await id.devices.list(accountId)).filter(d => !d.revokedAt).length, 1);
});

test('administrator authentication requires MFA enrollment and enforces RBAC', async t => {
  const { id } = await fixture(t);
  const provisioned = await id.admins.provision({ email: 'admin@example.test', password: PASSWORD, role: 'service-viewer' });
  await assert.rejects(id.admins.authenticate({ email: 'admin@example.test', password: PASSWORD, totpCode: totpCode(provisioned.secret) }),
    err => err.code === 'MFA_REQUIRED');
  const { recoveryCodes } = await id.admins.confirmMfa({
    adminId: provisioned.adminId, totpCode: totpCode(provisioned.secret),
  });
  assert.equal(recoveryCodes.length, 8);
  await assert.rejects(id.admins.authenticate({ email: 'admin@example.test', password: PASSWORD }),
    err => err.code === 'MFA_REQUIRED');
  const session = await id.admins.authenticate({
    email: 'admin@example.test', password: PASSWORD, totpCode: totpCode(provisioned.secret),
  });
  const ctx = await id.admins.authorize(session.token, 'audit:read');
  assert.equal(ctx.mfa, true);
  assert.equal(ctx.realm, 'admin');
  await assert.rejects(id.admins.authorize(session.token, 'accounts:read'), err => err.code === 'FORBIDDEN');
  await assert.rejects(id.userSessions.authenticate(session.token, { realm: 'user' }), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.gateway.authenticate(session.token), err => err.code === 'UNAUTHENTICATED');
  assert.equal((await id.audit.verify()).valid, true);
});

test('storage gateway derives ownership from verified sessions and rejects admin context', async t => {
  const { id } = await fixture(t, { quotaBytes: 64 * 1024 });
  const a = await registerAndVerify(id, 'owner@example.test');
  const b = await registerAndVerify(id, 'intruder@example.test');
  const da = await id.devices.register(a, { label: 'A' });
  const db = await id.devices.register(b, { label: 'B' });
  const sa = await id.userSessions.issue(a, { deviceId: da.deviceId, realm: 'user' });
  const sb = await id.userSessions.issue(b, { deviceId: db.deviceId, realm: 'user' });
  const ctxA = await id.gateway.authenticate(sa.token);
  const ctxB = await id.gateway.authenticate(sb.token);
  const adminProvision = await id.admins.provision({ email: 'root@example.test', password: PASSWORD, role: 'security-admin' });
  await id.admins.confirmMfa({ adminId: adminProvision.adminId, totpCode: totpCode(adminProvision.secret) });
  const adminSession = await id.admins.authenticate({
    email: 'root@example.test', password: PASSWORD, totpCode: totpCode(adminProvision.secret),
  });
  const adminCtx = await id.adminSessions.authenticate(adminSession.token, { realm: 'admin' });

  const objectId = newId(), keyA = generateKey(), keyB = generateKey();
  const scopeA = { accountId: a, objectId }, scopeB = { accountId: b, objectId };
  const secret = Buffer.from('owner-only backup');
  const envelopeA = seal(secret, keyA, scopeA);
  await id.gateway.put(ctxA, objectId, envelopeA);
  await assert.rejects(id.gateway.get(ctxB, objectId), { code: 'ENOENT' });
  assert.equal(await id.gateway.remove(ctxB, objectId), false);
  const envelopeB = seal(Buffer.from('intruder data'), keyB, scopeB);
  await id.gateway.put(ctxB, objectId, envelopeB);
  assert.deepEqual(unseal(await id.gateway.get(ctxA, objectId), keyA, scopeA), secret);
  assert.deepEqual(unseal(await id.gateway.get(ctxB, objectId), keyB, scopeB), Buffer.from('intruder data'));
  assert.throws(() => unseal(envelopeB, keyA, scopeA));
  await id.gateway.remove(ctxB, objectId);
  await assert.rejects(id.gateway.get(adminCtx, objectId), err => err.code === 'FORBIDDEN');
  await assert.rejects(id.gateway.put(adminCtx, objectId, envelopeA), err => err.code === 'FORBIDDEN');
  await assert.rejects(id.gateway.remove(adminCtx, objectId), err => err.code === 'FORBIDDEN');
  assert.equal((await id.gateway.usage(ctxA)).bytes, envelopeA.length);
});

test('verification challenges limit failed attempts and duplicate registration does not deliver challenges', async t => {
  const { id } = await fixture(t);
  const email = 'limits@example.test';
  const first = await id.accounts.register({ email, password: PASSWORD });
  const outboxBefore = id.outbox.list({ destination: email }).length;
  await assert.rejects(id.accounts.register({ email, password: PASSWORD }), err => err.code === 'CONFLICT');
  assert.equal(id.outbox.list({ destination: email }).length, outboxBefore);
  for (let i = 0; i < 5; i++) {
    await assert.rejects(id.accounts.verifyEmail({
      challengeId: first.verificationChallengeId, code: '0000000000000000',
    }), /invalid or expired/i);
  }
  const correct = id.outbox.list({ destination: email }).at(-1).code;
  await assert.rejects(id.accounts.verifyEmail({
    challengeId: first.verificationChallengeId, code: correct,
  }), err => err.code === 'INVALID_INPUT' || err.code === 'RATE_LIMITED');
});

test('session rotation invalidates the previous bearer token', async t => {
  const { id } = await fixture(t);
  const accountId = await registerAndVerify(id, 'rotate@example.test');
  const device = await id.devices.register(accountId, { label: 'tablet' });
  const original = await id.userSessions.issue(accountId, { deviceId: device.deviceId, realm: 'user' });
  const rotated = await id.userSessions.rotate(original.token, { realm: 'user' });
  assert.notEqual(rotated.token, original.token);
  await assert.rejects(id.userSessions.authenticate(original.token, { realm: 'user' }),
    err => err.code === 'UNAUTHENTICATED');
  assert.equal((await id.userSessions.authenticate(rotated.token, { realm: 'user' })).accountId, accountId);
});

test('hash-chained audit log detects tampering and excludes secrets', async t => {
  const { root, id } = await fixture(t);
  await id.accounts.register({ email: 'audit@example.test', password: PASSWORD });
  assert.equal((await id.audit.verify()).valid, true);
  const entries = await id.audit.read();
  assert.ok(entries.length >= 1);
  const serialized = JSON.stringify(entries);
  assert.equal(serialized.includes(PASSWORD), false);
  const file = join(root, 'state', 'audit.ndjson');
  const raw = await (await import('node:fs/promises')).readFile(file, 'utf8');
  assert.equal(raw.includes(PASSWORD), false);
  await writeFile(file, raw.replace('account.registered', 'account.registers'), 'utf8');
  assert.equal((await id.audit.verify()).valid, false);
});

test('OIDC authorization code + PKCE flow verifies RS256 ID tokens and rejects replay', async t => {
  const { id } = await fixture(t);
  const accountId = await registerAndVerify(id, 'oidc@example.test');
  const origin = 'http://127.0.0.1:3107';
  const localIssuer = new (await import('../src/kinetik-id/dev-issuer.js')).DevOidcIssuer({
    issuer: origin + '/v1/oidc',
    clientId: 'kinetik-dev',
    redirectUris: [origin + '/callback'],
  });
  const client = new OidcClient({
    issuer: origin + '/v1/oidc',
    clientId: 'kinetik-dev',
    redirectUri: origin + '/callback',
    allowInsecureHttp: true,
    fetchImpl: async (input, init) => {
      const url = new URL(input.toString());
      if (url.pathname.endsWith('/.well-known/openid-configuration')) {
        return new Response(JSON.stringify(localIssuer.discovery()), { status: 200 });
      }
      if (url.pathname.endsWith('/jwks')) {
        return new Response(JSON.stringify(localIssuer.jwks()), { status: 200 });
      }
      if (url.pathname.endsWith('/token')) {
        return new Response(JSON.stringify(localIssuer.token(Object.fromEntries(new URLSearchParams(init.body)))), { status: 200 });
      }
      throw new Error('Unexpected request ' + url.pathname);
    },
  });
  const request = await client.createAuthorizationRequest();
  const redirectTo = localIssuer.authorize({
    client_id: 'kinetik-dev',
    redirect_uri: origin + '/callback',
    response_type: 'code',
    scope: 'openid email',
    state: request.state,
    nonce: request.nonce,
    code_challenge: new URL(request.url).searchParams.get('code_challenge'),
    code_challenge_method: 'S256',
  }, { accountId, email: 'oidc@example.test', emailVerified: true });
  const code = new URL(redirectTo).searchParams.get('code');
  const exchange = await client.exchangeCode({
    code, state: request.state, expectedState: request.state,
    codeVerifier: request.codeVerifier, expectedNonce: request.nonce,
  });
  assert.equal(exchange.claims.sub, accountId);
  assert.equal(exchange.claims.email_verified, true);
  await assert.rejects(client.exchangeCode({
    code, state: request.state, expectedState: request.state,
    codeVerifier: request.codeVerifier, expectedNonce: request.nonce,
  }), /Invalid authorization code/);
  await assert.rejects(client.exchangeCode({
    code: 'abcdefghij123456', state: request.state, expectedState: 'other-state',
    codeVerifier: request.codeVerifier, expectedNonce: request.nonce,
  }), IdentityError);
});
