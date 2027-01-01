import { join } from 'node:path';
import { SessionRegistry } from '../sessions.js';
import { LocalObjectStore } from '../local-store.js';
import { DriveService } from '../drive/service.js';
import { AccountRegistry } from './accounts.js';
import { AdminRegistry } from './admins.js';
import { AuditLog } from './audit.js';
import { ChallengeService, DevOutbox } from './challenges.js';
import { ControlPlane } from './control.js';
import { DevOidcIssuer } from './dev-issuer.js';
import { DeviceRegistry } from './devices.js';
import { StorageGateway } from './gateway.js';
import { IdentitySessionManager } from './sessions.js';
import { JsonStore } from './store.js';
import { OidcClient } from './oidc.js';

export { AccountRegistry, AdminRegistry, AuditLog, ChallengeService, ControlPlane, DevOutbox, DevOidcIssuer,
  DeviceRegistry, IdentitySessionManager, JsonStore, OidcClient, StorageGateway };
export * from './errors.js';
export * from './rbac.js';
export * from './totp.js';
export * from './crypto.js';
export { pkceChallenge } from './oidc.js';

// Development-first KINETIK ID composition root. Production deployment is
// intentionally refused here: it requires an external OIDC provider, secure
// verification delivery, durable session/account storage, and an operational review.
export async function createKinetikId({
  dataDir,
  objectRoot,
  environment = 'development',
  now = Date.now,
  quotaBytes = 64 * 1024 * 1024,
  issuer = 'http://127.0.0.1:3007/v1/oidc',
  clientId = 'kinetik-id-dev-client',
  redirectUri = 'http://127.0.0.1:3007/callback',
  clientSecret = null,
} = {}) {
  if (environment !== 'development') {
    throw new Error('Production KINETIK ID requires external OIDC and secure delivery; this development composition root is refused');
  }
  if (typeof dataDir !== 'string' || !dataDir.trim() || typeof objectRoot !== 'string' || !objectRoot.trim()) {
    throw new TypeError('dataDir and objectRoot are required');
  }
  if (typeof now !== 'function') throw new TypeError('Clock must be callable');

  const audit = new AuditLog(join(dataDir, 'audit.ndjson'));
  await audit.load();
  const accountStore = new JsonStore(join(dataDir, 'accounts.json'));
  const adminStore = new JsonStore(join(dataDir, 'admins.json'));
  const usageStore = new JsonStore(join(dataDir, 'usage.json'), { usage: {} });
  const driveStore = new JsonStore(join(dataDir, 'drive.json'), { quotas: {}, objects: {}, versions: {}, keySlots: {} });
  await Promise.all([accountStore.load(), adminStore.load(), usageStore.load(), driveStore.load()]);
  const outbox = new DevOutbox();
  const challenges = new ChallengeService({ store: accountStore, outbox, now });
  const devices = new DeviceRegistry({ store: accountStore, audit, now });

  // Distinct registries and distinct metadata realms guarantee admin sessions
  // can never authenticate as user storage sessions or vice versa.
  const userSessionRegistry = new SessionRegistry({ now });
  const adminSessionRegistry = new SessionRegistry({ now, ttlMs: 15 * 60 * 1000 });
  const userSessions = new IdentitySessionManager({ sessions: userSessionRegistry, devices, audit, now });
  const adminSessions = new IdentitySessionManager({ sessions: adminSessionRegistry, audit, now });

  const accounts = new AccountRegistry({
    store: accountStore,
    challenges,
    audit,
    now,
    issuer: 'KINETIK ID (development)',
    onCredentialsReset: async (accountId) => {
      await devices.revokeAll(accountId, 'system');
      userSessions.revokeAccount(accountId);
    },
  });
  const admins = new AdminRegistry({
    store: adminStore,
    sessions: adminSessions,
    audit,
    now,
    issuer: 'KINETIK Admin (development)',
  });
  const gateway = new StorageGateway({
    sessions: userSessions,
    store: new LocalObjectStore(objectRoot),
    usageStore,
    audit,
    quotaBytes,
    quotaFor: accountId => driveStore.read(state => state.quotas?.[accountId] ?? quotaBytes),
  });
  const drive = new DriveService({
    gateway,
    sessions: userSessions,
    store: driveStore,
    audit,
    now,
    defaultQuotaBytes: quotaBytes,
  });

  const control = new ControlPlane({
    accounts,
    admins,
    devices,
    userSessions,
    adminSessions,
    drive,
    gateway,
    audit,
    store: accountStore,
    now,
  });

  const oidcIssuer = new DevOidcIssuer({
    issuer,
    clientId,
    clientSecret,
    redirectUris: [redirectUri],
    now,
  });
  const oidcClient = new OidcClient({
    issuer,
    clientId,
    clientSecret,
    redirectUri,
    allowInsecureHttp: true,
    now,
  });

  return Object.freeze({
    environment,
    audit,
    outbox,
    challenges,
    devices,
    accounts,
    admins,
    userSessions,
    adminSessions,
    gateway,
    drive,
    control,
    oidcIssuer,
    oidcClient,
    oidcConfig: Object.freeze({ issuer, clientId, clientSecret, redirectUri }),
    stores: Object.freeze({ accountStore, adminStore, usageStore, driveStore }),
  });
}
