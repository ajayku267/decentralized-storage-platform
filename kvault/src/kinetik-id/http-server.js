import { createServer } from 'node:http';
import { MAX_ENVELOPE_BYTES } from '../envelope.js';
import { handleDriveDashboard, handleDriveRoute } from '../drive/routes.js';
import { handleAdminDashboard } from './admin-routes.js';
import { constantTimeEqual } from './crypto.js';
import { DevOidcIssuer } from './dev-issuer.js';
import { Errors, IdentityError } from './errors.js';
import { ADMIN_ROLES } from './rbac.js';

const TOKEN_PATTERN = /^[a-f0-9]{64}$/;
const OBJECT_ID_PATTERN = /^[a-f0-9]{32}$/;
const COOKIE_NAMES = { user: 'kinetik_id', admin: 'kinetik_admin' };
const MAX_OBJECT_BODY = MAX_ENVELOPE_BYTES + 64;
const DEFAULT_RATE_LIMIT = { max: 240, windowMs: 60_000, bucketSize: 5000 };

function securityHeaders(res) {
  res.setHeader('cache-control', 'no-store');
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('content-security-policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('x-frame-options', 'DENY');
}

function send(res, status, body, extra = {}) {
  securityHeaders(res);
  const payload = Buffer.from(JSON.stringify(body), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': payload.length,
    ...extra,
  });
  res.end(payload);
}

function sendBinary(res, status, buffer, contentType) {
  securityHeaders(res);
  res.writeHead(status, {
    'content-type': contentType,
    'content-length': buffer.length,
  });
  res.end(buffer);
}

function fail(res, error) {
  if (error?.name === 'IdentityQuotaError' || error?.code === 'QUOTA_EXCEEDED') {
    return send(res, 413, { error: { code: 'QUOTA_EXCEEDED', message: error.message } });
  }
  if (error?.code === 'UNAUTHENTICATED' || error?.status === 401) {
    return send(res, 401, { error: { code: 'UNAUTHENTICATED', message: error.message } });
  }
  if (error instanceof IdentityError && error.status === 403) {
    return send(res, 403, { error: { code: error.code || 'FORBIDDEN', message: error.message } });
  }
  if (error?.status >= 400 && error?.status < 500 && error?.code) {
    return send(res, error.status, { error: { code: error.code, message: error.message } });
  }
  if (error?.code === 'ENOENT') return send(res, 404, { error: { code: 'NOT_FOUND', message: 'Object not found' } });
  if (error?.code === 'EEXIST') return send(res, 409, { error: { code: 'CONFLICT', message: 'Object already exists' } });
  console.error('[kinetik-id] unhandled error:', error?.message);
  return send(res, 500, { error: { code: 'INTERNAL', message: 'Internal server error' } });
}

async function readBody(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw Errors.invalidInput('Payload too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readJson(req, limit) {
  const raw = await readBody(req, limit);
  if (raw.length === 0) return {};
  let parsed;
  try { parsed = JSON.parse(raw.toString('utf8')); } catch { throw Errors.invalidInput('Malformed JSON'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw Errors.invalidInput('JSON object required');
  return parsed;
}

function readCookies(req) {
  const header = req.headers.cookie;
  if (!header || header.length > 4096) return {};
  const cookies = {};
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 1) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (/^[A-Za-z0-9_.-]{1,64}$/.test(key) && /^[A-Za-z0-9_-]{1,256}$/.test(value)) cookies[key] = value;
  }
  return cookies;
}

function cookieHeader(name, token, maxAgeSeconds) {
  // Development runs over loopback HTTP. Production requires TLS, Secure and
  // the __Host- cookie prefix; this composition root refuses production mode.
  return `${name}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}`;
}

class RateLimiter {
  #hits = new Map();
  #max;
  #windowMs;
  #bucketSize;
  #lastSweep = 0;
  constructor({ max, windowMs, bucketSize }) {
    this.#max = max;
    this.#windowMs = windowMs;
    this.#bucketSize = bucketSize;
  }
  check(key, now) {
    if (now - this.#lastSweep > this.#windowMs) {
      for (const [k, entry] of this.#hits) if (entry.resetAt <= now) this.#hits.delete(k);
      this.#lastSweep = now;
    }
    const entry = this.#hits.get(key);
    if (!entry || entry.resetAt <= now) {
      if (this.#hits.size >= this.#bucketSize) throw Errors.rateLimited();
      this.#hits.set(key, { count: 1, resetAt: now + this.#windowMs });
      return;
    }
    if (entry.count >= this.#max) throw Errors.rateLimited();
    entry.count++;
  }
}

// Dependency-free development HTTP API for KINETIK ID and the K·VAULT storage
// boundary. Every storage operation derives its tenant from a verified session.
export function createKinetikIdServer(identity, {
  host = '127.0.0.1', port = 0, maxJsonBytes = 64 * 1024,
  rateLimit = DEFAULT_RATE_LIMIT, dashboardDir = null, adminDashboardDir = null,
} = {}) {
  const limiter = new RateLimiter(rateLimit);
  const now = Date.now;
  const sameOrigin = (req) => {
    const origin = req.headers.origin;
    if (!origin) return true;
    try {
      const expected = `http://${host}:${actualPort}`;
      return origin === expected;
    } catch { return false; }
  };
  let actualPort = port;
  let oidcIssuer = identity.oidcIssuer;

  async function authenticateRequest(req, realm, { stateChanging = false } = {}) {
    const authHeader = req.headers.authorization ?? null;
    const cookieToken = readCookies(req)[COOKIE_NAMES[realm]] ?? null;
    if (authHeader && cookieToken) throw Errors.invalidInput('Use either Bearer authorization or session cookie');
    if (stateChanging && !sameOrigin(req)) throw Errors.forbidden('Origin not allowed');
    let token, viaCookie = false;
    if (authHeader) {
      const match = /^Bearer ([A-Za-z0-9._~+/=-]+)$/.exec(authHeader);
      if (!match) throw Errors.unauthenticated('Invalid authorization header');
      token = match[1];
    } else if (cookieToken) {
      token = cookieToken;
      viaCookie = true;
    } else {
      throw Errors.unauthenticated();
    }
    if (!TOKEN_PATTERN.test(token)) throw Errors.unauthenticated();
    const manager = realm === 'admin' ? identity.adminSessions : identity.userSessions;
    const ctx = await manager.authenticate(token, { realm });
    if (viaCookie && stateChanging) {
      const provided = req.headers['x-kinetik-csrf'];
      if (typeof provided !== 'string' || !constantTimeEqual(provided, ctx.csrfToken ?? '')) {
        throw Errors.forbidden('CSRF token mismatch');
      }
    }
    return { ctx, token, viaCookie };
  }

  async function adminAccess(req, permission, stateChanging = false) {
    const result = await authenticateRequest(req, 'admin', { stateChanging });
    await identity.admins.authorize(result.token, permission, result.ctx);
    return result;
  }

  async function handle(req, res) {
    const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const path = url.pathname;
    const method = req.method;
    const clientKey = req.socket.remoteAddress || 'unknown';
    limiter.check(`${clientKey}:${method}`, now());

    if (method === 'GET' && path === '/health') {
      return send(res, 200, { status: 'ok', service: 'kinetik-id', environment: identity.environment });
    }
    if (await handleDriveDashboard({ req, res, path, method, dashboardDir })) return;
    if (await handleAdminDashboard({ req, res, path, method, adminDashboardDir })) return;
    if (await handleDriveRoute({ req, res, path, method, url, identity, authenticateRequest,
      readBody, readJson, send, sendBinary, maxJsonBytes })) return;

    // Development outbox: local-only affordance for verifying real challenges.
    if (method === 'GET' && path === '/v1/dev/outbox') {
      if (identity.environment !== 'development' || !['127.0.0.1', '::ffff:127.0.0.1', '::1', 'localhost'].includes(clientKey)) {
        throw Errors.notFound();
      }
      return send(res, 200, { messages: identity.outbox.list({
        kind: url.searchParams.get('kind') ?? undefined,
        destination: url.searchParams.get('destination') ?? undefined,
      }) });
    }

    // OIDC development provider endpoints.
    if (path === '/v1/oidc/.well-known/openid-configuration' && method === 'GET') {
      return send(res, 200, oidcIssuer.discovery());
    }
    if (path === '/v1/oidc/jwks' && method === 'GET') {
      return send(res, 200, oidcIssuer.jwks());
    }
    if (path === '/v1/oidc/authorize' && method === 'POST') {
      const body = await readJson(req, maxJsonBytes);
      const session = await identity.accounts.authenticate({
        email: body.email, password: body.password, totpCode: body.totpCode, recoveryCode: body.recoveryCode,
      });
      const account = await identity.accounts.getAccount(session.accountId);
      const redirectTo = oidcIssuer.authorize(body, {
        accountId: account.accountId, email: account.email, emailVerified: Boolean(account.emailVerifiedAt),
      });
      return send(res, 200, { redirectTo });
    }
    if (path === '/v1/oidc/token' && method === 'POST') {
      const raw = (await readBody(req, maxJsonBytes)).toString('utf8');
      const params = Object.fromEntries(new URLSearchParams(raw));
      return send(res, 200, oidcIssuer.token(params));
    }
    if (path === '/v1/oidc/userinfo' && method === 'GET') {
      const match = /^Bearer ([A-Za-z0-9]+)$/.exec(req.headers.authorization ?? '');
      if (!match) throw Errors.unauthenticated();
      return send(res, 200, oidcIssuer.userinfo(match[1]));
    }

    // User registration and verification.
    if (path === '/v1/auth/register' && method === 'POST') {
      const body = await readJson(req, maxJsonBytes);
      const result = await identity.accounts.register(body);
      return send(res, 202, result);
    }
    if (path === '/v1/auth/verify-email' && method === 'POST') {
      const body = await readJson(req, maxJsonBytes);
      return send(res, 200, await identity.accounts.verifyEmail(body));
    }
    if (path === '/v1/auth/login' && method === 'POST') {
      const body = await readJson(req, maxJsonBytes);
      const auth = await identity.accounts.authenticate(body);
      const device = await identity.devices.register(auth.accountId, {
        label: body.deviceLabel, userAgent: req.headers['user-agent'] ?? null,
      });
      const session = await identity.userSessions.issue(auth.accountId, {
        deviceId: device.deviceId, realm: 'user', mfa: auth.mfaEnabled,
      });
      const bearerMode = req.headers['x-kinetik-session'] === 'bearer';
      if (!bearerMode) res.setHeader('set-cookie', cookieHeader(COOKIE_NAMES.user, session.token, 900));
      const publicSession = bearerMode ? session : (({ token: _hidden, ...rest }) => rest)(session);
      return send(res, 200, { ...publicSession, accountId: auth.accountId, mfaEnabled: auth.mfaEnabled });
    }
    if (path === '/v1/auth/logout' && method === 'POST') {
      const { token } = await authenticateRequest(req, 'user', { stateChanging: true });
      identity.userSessions.revoke(token);
      res.setHeader('set-cookie', cookieHeader(COOKIE_NAMES.user, '', 0));
      return send(res, 200, { revoked: true });
    }
    if (path === '/v1/auth/me' && method === 'GET') {
      const { ctx, viaCookie } = await authenticateRequest(req, 'user');
      const account = await identity.accounts.getAccount(ctx.accountId);
      return send(res, 200, {
        account,
        deviceId: ctx.deviceId,
        sessionExpiresAt: ctx.expiresAt,
        // Cookie sessions need the current CSRF token after a page reload.
        csrfToken: viaCookie ? ctx.csrfToken : null,
      });
    }
    if (path === '/v1/auth/usage' && method === 'GET') {
      const { ctx } = await authenticateRequest(req, 'user');
      return send(res, 200, await identity.gateway.usage(ctx));
    }
    if (path === '/v1/auth/devices' && method === 'GET') {
      const { ctx } = await authenticateRequest(req, 'user');
      return send(res, 200, { devices: await identity.devices.list(ctx.accountId) });
    }
    const deviceMatch = /^\/v1\/auth\/devices\/([a-f0-9]{32})$/.exec(path);
    if (deviceMatch && method === 'DELETE') {
      const { ctx } = await authenticateRequest(req, 'user', { stateChanging: true });
      const deviceId = deviceMatch[1];
      const revoked = await identity.devices.revoke(ctx.accountId, deviceId);
      const sessions = await identity.userSessions.revokeDevice(ctx.accountId, deviceId);
      if (!revoked && sessions === 0) throw Errors.notFound('Device not found');
      return send(res, 200, { revoked, sessionsRevoked: sessions });
    }
    if (path === '/v1/auth/mfa/enroll' && method === 'POST') {
      const { ctx } = await authenticateRequest(req, 'user', { stateChanging: true });
      return send(res, 200, await identity.accounts.startMfaEnrollment(ctx.accountId));
    }
    if (path === '/v1/auth/mfa/confirm' && method === 'POST') {
      const { ctx } = await authenticateRequest(req, 'user', { stateChanging: true });
      const body = await readJson(req, maxJsonBytes);
      return send(res, 200, await identity.accounts.confirmMfaEnrollment(ctx.accountId, body));
    }
    if (path === '/v1/auth/mfa/disable' && method === 'POST') {
      const { ctx } = await authenticateRequest(req, 'user', { stateChanging: true });
      const body = await readJson(req, maxJsonBytes);
      await identity.accounts.disableMfa(ctx.accountId, body);
      return send(res, 200, { mfaEnabled: false });
    }
    if (path === '/v1/auth/recovery/start' && method === 'POST') {
      const body = await readJson(req, maxJsonBytes);
      return send(res, 202, await identity.accounts.beginRecovery(body));
    }
    if (path === '/v1/auth/recovery/complete' && method === 'POST') {
      const body = await readJson(req, maxJsonBytes);
      return send(res, 200, await identity.accounts.completeRecovery(body));
    }

    // Storage data plane: ownership always comes from the verified user session.
    const objectMatch = /^\/v1\/objects\/([a-f0-9]{32})$/.exec(path);
    if (objectMatch && ['PUT', 'GET', 'DELETE'].includes(method)) {
      const objectId = objectMatch[1];
      if (url.searchParams.has('owner') || url.searchParams.has('accountId') || url.searchParams.has('userId')) {
        throw Errors.invalidInput('Ownership is derived from the authenticated session; owner parameters are forbidden');
      }
      const { ctx } = await authenticateRequest(req, 'user', { stateChanging: method !== 'GET' });
      if (method === 'PUT') {
        const envelope = await readBody(req, MAX_OBJECT_BODY);
        const result = await identity.gateway.put(ctx, objectId, envelope);
        return send(res, 201, result);
      }
      if (method === 'GET') {
        const envelope = await identity.gateway.get(ctx, objectId);
        return sendBinary(res, 200, envelope, 'application/vnd.kinetik.kvault+binary');
      }
      return send(res, 200, { deleted: await identity.gateway.remove(ctx, objectId) });
    }

    // Separately authenticated administrator control plane (metadata only).
    if (path === '/v1/admin/login' && method === 'POST') {
      const body = await readJson(req, maxJsonBytes);
      const session = await identity.admins.authenticate(body);
      const bearerMode = req.headers['x-kinetik-session'] === 'bearer';
      if (!bearerMode) res.setHeader('set-cookie', cookieHeader(COOKIE_NAMES.admin, session.token, 900));
      const publicSession = bearerMode ? session : (({ token: _hidden, ...rest }) => rest)(session);
      return send(res, 200, publicSession);
    }
    if (path === '/v1/admin/logout' && method === 'POST') {
      const { token } = await authenticateRequest(req, 'admin', { stateChanging: true });
      identity.adminSessions.revoke(token);
      res.setHeader('set-cookie', cookieHeader(COOKIE_NAMES.admin, '', 0));
      return send(res, 200, { revoked: true });
    }
    if (path === '/v1/admin/me' && method === 'GET') {
      const { ctx, viaCookie } = await authenticateRequest(req, 'admin');
      const admin = await identity.admins.getAdmin(ctx.accountId);
      return send(res, 200, {
        admin, mfa: ctx.mfa, expiresAt: ctx.expiresAt,
        permissions: ADMIN_ROLES[ctx.role] ?? [],
        csrfToken: viaCookie ? ctx.csrfToken : null,
      });
    }
    if (path === '/v1/admin/overview' && method === 'GET') {
      await adminAccess(req, 'service:health:read');
      return send(res, 200, await identity.control.overview());
    }
    if (path === '/v1/admin/accounts' && method === 'GET') {
      await adminAccess(req, 'accounts:read');
      const search = url.searchParams.get('search');
      const status = url.searchParams.get('status');
      if (status !== null && status !== '' && !['active', 'disabled'].includes(status)) {
        throw Errors.invalidInput('Invalid account status filter');
      }
      if (search !== null && search.length > 128) throw Errors.invalidInput('Invalid search filter');
      const limitParam = url.searchParams.get('limit');
      const limit = limitParam === null ? 100 : Number(limitParam);
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500) throw Errors.invalidInput('Invalid limit');
      const needle = (search ?? '').trim().toLowerCase();
      const all = await identity.accounts.listAccounts({ limit: 500 });
      const filtered = all.filter(account =>
        (!status || account.status === status) &&
        (!needle || account.accountId.includes(needle) || account.email.toLowerCase().includes(needle) ||
          (account.displayName ?? '').toLowerCase().includes(needle))
      ).slice(0, limit);
      const [devices, sessions] = await Promise.all([
        identity.devices.listAll(),
        Promise.resolve(identity.userSessions.listActive({ realm: 'user' })),
      ]);
      const enriched = [];
      for (const account of filtered) {
        const storage = await identity.drive.inspectAccount(account.accountId);
        enriched.push({
          ...account,
          usageBytes: storage.usageBytes,
          quotaBytes: storage.quotaBytes,
          objectCount: storage.objectCount,
          mfaEnabled: account.mfaEnabled,
          deviceCount: devices.filter(d => d.accountId === account.accountId && !d.revokedAt).length,
          activeSessions: sessions.filter(s => s.accountId === account.accountId).length,
        });
      }
      return send(res, 200, { accounts: enriched, total: all.length });
    }
    const adminAccountDetail = /^\/v1\/admin\/accounts\/([a-f0-9]{32})$/.exec(path);
    if (adminAccountDetail && method === 'GET') {
      await adminAccess(req, 'accounts:read');
      return send(res, 200, await identity.control.accountDetails(adminAccountDetail[1]));
    }
    const adminDisable = /^\/v1\/admin\/accounts\/([a-f0-9]{32})\/disable$/.exec(path);
    if (adminDisable && method === 'POST') {
      const { ctx } = await adminAccess(req, 'accounts:disable', true);
      await identity.accounts.setStatus(adminDisable[1], 'disabled', ctx);
      return send(res, 200, { accountId: adminDisable[1], status: 'disabled' });
    }
    const adminEnable = /^\/v1\/admin\/accounts\/([a-f0-9]{32})\/enable$/.exec(path);
    if (adminEnable && method === 'POST') {
      const { ctx } = await adminAccess(req, 'accounts:enable', true);
      await identity.accounts.setStatus(adminEnable[1], 'active', ctx);
      return send(res, 200, { accountId: adminEnable[1], status: 'active' });
    }
    const adminQuota = /^\/v1\/admin\/accounts\/([a-f0-9]{32})\/quota$/.exec(path);
    if (adminQuota && method === 'POST') {
      const { ctx } = await adminAccess(req, 'quotas:manage', true);
      const body = await readJson(req, maxJsonBytes);
      return send(res, 200, await identity.drive.setQuota(adminQuota[1], body.quotaBytes, ctx));
    }
    const adminAccountDevices = /^\/v1\/admin\/accounts\/([a-f0-9]{32})\/devices$/.exec(path);
    if (adminAccountDevices && method === 'GET') {
      await adminAccess(req, 'devices:read');
      return send(res, 200, { devices: await identity.devices.list(adminAccountDevices[1]) });
    }
    const adminDeviceRevoke = /^\/v1\/admin\/accounts\/([a-f0-9]{32})\/devices\/([a-f0-9]{32})\/revoke$/.exec(path);
    if (adminDeviceRevoke && method === 'POST') {
      const { ctx } = await adminAccess(req, 'devices:revoke', true);
      const [, accountId, deviceId] = adminDeviceRevoke;
      await identity.devices.find(accountId, deviceId);
      await identity.devices.revoke(accountId, deviceId, { realm: 'admin', actorId: ctx.accountId });
      const sessionsRevoked = await identity.userSessions.revokeDevice(accountId, deviceId,
        { realm: 'admin', actorId: ctx.accountId });
      return send(res, 200, { accountId, deviceId, revoked: true, sessionsRevoked });
    }
    const adminRevokeAccountSessions = /^\/v1\/admin\/accounts\/([a-f0-9]{32})\/sessions\/revoke$/.exec(path);
    if (adminRevokeAccountSessions && method === 'POST') {
      const { ctx } = await adminAccess(req, 'sessions:revoke', true);
      return send(res, 200, await identity.control.revokeAccountSessions(adminRevokeAccountSessions[1], ctx));
    }
    if (path === '/v1/admin/storage' && method === 'GET') {
      await adminAccess(req, 'quotas:manage');
      return send(res, 200, await identity.control.storageAnalytics());
    }
    if (path === '/v1/admin/devices' && method === 'GET') {
      await adminAccess(req, 'devices:read');
      return send(res, 200, { devices: await identity.control.deviceInventory() });
    }
    const adminDevices = /^\/v1\/admin\/devices\/([a-f0-9]{32})$/.exec(path);
    if (adminDevices && method === 'GET') {
      await adminAccess(req, 'devices:read');
      return send(res, 200, { devices: await identity.devices.list(adminDevices[1]) });
    }
    if (path === '/v1/admin/sessions' && method === 'GET') {
      await adminAccess(req, 'sessions:read');
      return send(res, 200, { sessions: identity.control.sessionInventory({ realm: url.searchParams.get('realm') }) });
    }
    if (path === '/v1/admin/sessions/revoke-user-all' && method === 'POST') {
      const { ctx } = await adminAccess(req, 'sessions:revoke', true);
      return send(res, 200, await identity.control.revokeAllUserSessions(ctx));
    }
    if (path === '/v1/admin/security' && method === 'GET') {
      await adminAccess(req, 'admins:read');
      return send(res, 200, await identity.control.securityPosture());
    }
    if (path === '/v1/admin/audit' && method === 'GET') {
      await adminAccess(req, 'audit:read');
      const entries = await identity.control.auditQuery({
        search: url.searchParams.get('search') ?? '',
        action: url.searchParams.get('action') ?? '',
        realm: url.searchParams.get('realm') ?? '',
        limit: url.searchParams.get('limit') ?? 100,
      });
      return send(res, 200, { entries, chain: await identity.audit.verify() });
    }
    if (path === '/v1/admin/health' && method === 'GET') {
      await adminAccess(req, 'service:health:read');
      const overview = await identity.control.overview();
      return send(res, 200, {
        status: 'ok', environment: identity.environment, at: overview.generatedAt,
        auditChain: await identity.audit.verify(), totals: overview.totals,
      });
    }
    if (path === '/v1/admin/admins' && method === 'GET') {
      await adminAccess(req, 'admins:read');
      return send(res, 200, { admins: await identity.admins.listAdmins() });
    }
    if (path === '/v1/admin/settings' && method === 'GET') {
      await adminAccess(req, 'service:health:read');
      return send(res, 200, identity.control.settings());
    }
    if (path === '/v1/admin/maintenance/reconcile' && method === 'POST') {
      const { ctx } = await adminAccess(req, 'quotas:manage', true);
      return send(res, 200, await identity.control.reconcile(ctx));
    }

    throw Errors.notFound();
  }

  const server = createServer((req, res) => {
    handle(req, res).catch(error => fail(res, error));
  });

  return {
    server,
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen({ host, port }, () => {
          server.removeListener('error', reject);
          actualPort = server.address().port;
          if (port === 0 && identity.oidcConfig) {
            const { clientId, clientSecret, redirectUri } = identity.oidcConfig;
            oidcIssuer = new DevOidcIssuer({
              issuer: `http://${host}:${actualPort}/v1/oidc`,
              clientId,
              clientSecret,
              redirectUris: [redirectUri],
            });
          }
          resolve({ host, port: actualPort, origin: `http://${host}:${actualPort}` });
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    },
    get origin() { return `http://${host}:${actualPort}`; },
  };
}
