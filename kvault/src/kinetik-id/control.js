import { MAX_ENVELOPE_BYTES } from '../envelope.js';
import { validateId } from '../identity.js';
import { ADMIN_ROLES, ALL_ADMIN_PERMISSIONS } from './rbac.js';
import { Errors } from './errors.js';

const MAX_ACCOUNTS = 500;
const MAX_AUDIT_LIMIT = 1000;

function clampLimit(value, fallback, max) {
  if (value === undefined || value === null || value === '') return fallback;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > max) {
    throw Errors.invalidInput('Invalid limit');
  }
  return parsed;
}

function searchMatch(entry, needle) {
  if (!needle) return true;
  const haystack = [
    entry.action, entry.actorRealm, entry.actorId, entry.targetType, entry.targetId,
    entry.outcome, JSON.stringify(entry.detail ?? {}),
  ].filter(Boolean).join(' ').toLowerCase();
  return haystack.includes(needle);
}

// Permission-scoped administrator control plane. All data is real operational
// metadata derived from the identity stores, session registries and the
// authoritative local object listing. There is intentionally no method that
// reads, decrypts or returns user plaintext, master keys, recovery keys, key
// slots, passwords, tokens or ciphertext.
export class ControlPlane {
  #accounts;
  #admins;
  #devices;
  #userSessions;
  #adminSessions;
  #drive;
  #gateway;
  #audit;
  #store;
  #now;
  constructor({ accounts, admins, devices, userSessions, adminSessions, drive, gateway, audit, store, now = Date.now }) {
    if (!accounts || !admins || !devices || !userSessions || !adminSessions || !drive || !gateway || !audit || !store) {
      throw new TypeError('Control plane dependencies required');
    }
    this.#accounts = accounts;
    this.#admins = admins;
    this.#devices = devices;
    this.#userSessions = userSessions;
    this.#adminSessions = adminSessions;
    this.#drive = drive;
    this.#gateway = gateway;
    this.#audit = audit;
    this.#store = store;
    this.#now = now;
  }

  // Aggregate, non-identifying counters only. Safe for every authenticated
  // administrator realm, including read-only service viewers.
  async overview() {
    const [accounts, admins, devices, userSessions, adminSessions, storage, chain] = await Promise.all([
      this.#accounts.listAccounts({ limit: MAX_ACCOUNTS }),
      this.#admins.listAdmins(),
      this.#devices.listAll(),
      Promise.resolve(this.#userSessions.listActive({ realm: 'user' })),
      Promise.resolve(this.#adminSessions.listActive({ realm: 'admin' })),
      this.#gateway.reconcileUsage(),
      this.#audit.verify(),
    ]);
    return Object.freeze({
      generatedAt: this.#now(),
      totals: Object.freeze({
        accounts: accounts.length,
        activeAccounts: accounts.filter(a => a.status === 'active').length,
        disabledAccounts: accounts.filter(a => a.status === 'disabled').length,
        verifiedAccounts: accounts.filter(a => Boolean(a.emailVerifiedAt)).length,
        mfaAccounts: accounts.filter(a => a.mfaEnabled).length,
        administrators: admins.length,
        activeAdministrators: admins.filter(a => a.status === 'active').length,
        devices: devices.length,
        activeDevices: devices.filter(d => !d.revokedAt).length,
        activeUserSessions: userSessions.length,
        activeAdminSessions: adminSessions.length,
        storageAccounts: storage.accounts,
        storageObjects: storage.objects,
        storageBytes: storage.bytes,
        systemQuotaBytes: this.#gateway.quotaBytes,
        auditEntries: chain.entries,
        auditChainValid: chain.valid,
      }),
    });
  }

  async accountDetails(accountId) {
    validateId(accountId);
    const account = await this.#accounts.getAccount(accountId);
    const [devices, sessions, storage] = await Promise.all([
      this.#devices.list(accountId),
      Promise.resolve(this.#userSessions.listActive({ realm: 'user', accountId })),
      this.#drive.inspectAccount(accountId),
    ]);
    return { account, devices, sessions, storage };
  }

  async storageAnalytics() {
    const accounts = await this.#accounts.listAccounts({ limit: MAX_ACCOUNTS });
    const rows = [];
    for (const account of accounts) {
      rows.push(await this.#drive.inspectAccount(account.accountId));
    }
    const totals = rows.reduce((acc, row) => ({
      quotaBytes: acc.quotaBytes + row.quotaBytes,
      usageBytes: acc.usageBytes + row.usageBytes,
      objects: acc.objects + row.objectCount,
    }), { quotaBytes: 0, usageBytes: 0, objects: 0 });
    return {
      systemQuotaBytes: this.#gateway.quotaBytes,
      defaultQuotaBytes: this.#drive.defaultQuotaBytes,
      totals,
      accounts: rows,
    };
  }

  async deviceInventory() {
    const [devices, sessions] = await Promise.all([
      this.#devices.listAll(),
      Promise.resolve(this.#userSessions.listActive({ realm: 'user' })),
    ]);
    const activeByDevice = new Map();
    for (const session of sessions) {
      if (session.deviceId) activeByDevice.set(session.deviceId, (activeByDevice.get(session.deviceId) ?? 0) + 1);
    }
    return devices.map(device => ({
      ...device,
      activeSessions: activeByDevice.get(device.deviceId) ?? 0,
    }));
  }

  sessionInventory({ realm = null } = {}) {
    if (realm !== null && realm !== 'user' && realm !== 'admin') throw Errors.invalidInput('Invalid realm');
    if (realm === 'admin') return this.#adminSessions.listActive({ realm: 'admin' });
    if (realm === 'user') return this.#userSessions.listActive({ realm: 'user' });
    return [...this.#userSessions.listActive({ realm: 'user' }), ...this.#adminSessions.listActive({ realm: 'admin' })]
      .sort((a, b) => (b.authTime ?? 0) - (a.authTime ?? 0) || a.accountId.localeCompare(b.accountId));
  }

  async revokeAccountSessions(accountId, actor) {
    validateId(accountId);
    const revoked = this.#userSessions.revokeAccount(accountId);
    if (revoked > 0) {
      await this.#audit.append({
        actorRealm: actor?.realm ?? 'admin', actorId: actor?.actorId ?? null,
        action: 'session.revoked_account', targetType: 'account', targetId: accountId,
        detail: { revoked },
      });
    }
    return { accountId, revoked };
  }

  async revokeAllUserSessions(actor) {
    return { revoked: await this.#userSessions.revokeAllUserSessions(actor) };
  }

  async securityPosture() {
    const [accounts, admins, devices, userSessions, adminSessions, chain, entries] = await Promise.all([
      this.#accounts.listAccounts({ limit: MAX_ACCOUNTS }),
      this.#admins.listAdmins(),
      this.#devices.listAll(),
      Promise.resolve(this.#userSessions.listActive({ realm: 'user' })),
      Promise.resolve(this.#adminSessions.listActive({ realm: 'admin' })),
      this.#audit.verify(),
      this.#audit.read({ limit: MAX_AUDIT_LIMIT }),
    ]);
    const lockedUsers = await this.#store.read(state =>
      Object.values(state.accounts ?? {}).filter(a => (a.lockedUntil ?? 0) > this.#now()).length
    );
    const adminActions = entries.filter(entry => entry.actorRealm === 'admin').slice(-25).reverse();
    const deniedActions = entries.filter(entry => entry.outcome === 'denied').slice(-25).reverse();
    return {
      administrators: admins,
      roles: ADMIN_ROLES,
      permissions: ALL_ADMIN_PERMISSIONS,
      posture: {
        mandatoryAdminMfa: true,
        realmSeparation: true,
        csrfProtection: true,
        userMfaEnrolled: accounts.filter(a => a.mfaEnabled).length,
        userMfaPending: accounts.filter(a => !a.mfaEnabled && a.status === 'active').length,
        lockedUserAccounts: lockedUsers,
        activeDevices: devices.filter(d => !d.revokedAt).length,
        revokedDevices: devices.filter(d => Boolean(d.revokedAt)).length,
        activeUserSessions: userSessions.length,
        activeAdminSessions: adminSessions.length,
        auditEntries: chain.entries,
        auditChainValid: chain.valid,
      },
      recentAdminActions: adminActions,
      recentDeniedActions: deniedActions,
    };
  }

  async auditQuery({ search = '', action = '', realm = '', limit = 100 } = {}) {
    const safeLimit = clampLimit(limit, 100, MAX_AUDIT_LIMIT);
    if (typeof search !== 'string' || search.length > 128 ||
        typeof action !== 'string' || action.length > 64 ||
        typeof realm !== 'string' || realm.length > 32) {
      throw Errors.invalidInput('Invalid audit filter');
    }
    if (realm && !['admin', 'user', 'system'].includes(realm.trim().toLowerCase())) {
      throw Errors.invalidInput('Invalid realm filter');
    }
    const entries = await this.#audit.read({ limit: safeLimit });
    const needle = search.trim().toLowerCase();
    const actionNeedle = action.trim().toLowerCase();
    const realmNeedle = realm.trim().toLowerCase();
    return entries.filter(entry =>
      (!actionNeedle || entry.action.toLowerCase().includes(actionNeedle)) &&
      (!realmNeedle || String(entry.actorRealm ?? '').toLowerCase() === realmNeedle) &&
      searchMatch(entry, needle)
    ).reverse();
  }

  settings() {
    return {
      environment: 'development',
      securityPolicy: {
        mandatoryAdminMfa: true,
        denyByDefaultRbac: true,
        separateAdminSessions: true,
        csrfProtection: true,
        sameOriginStateChanges: true,
        ciphertextAndSecretsNeverExposed: true,
      },
      limits: {
        systemQuotaBytes: this.#gateway.quotaBytes,
        defaultAccountQuotaBytes: this.#drive.defaultQuotaBytes,
        maxEnvelopeBytes: MAX_ENVELOPE_BYTES,
        userSessionTtlMs: this.#userSessions.ttlMs,
        adminSessionTtlMs: this.#adminSessions.ttlMs,
        maxSessionsPerRegistry: this.#userSessions.maxSessions,
      },
      roles: ADMIN_ROLES,
      permissions: ALL_ADMIN_PERMISSIONS,
      notes: [
        'Local development composition root; production deployment is intentionally refused.',
        'Authoritative quota accounting is derived from published .kv files, not the cached usage ledger.',
        'Administrative roles never grant object decryption, key access or storage session issuance.',
      ],
    };
  }

  async reconcile(actor) {
    const accounts = await this.#accounts.listAccounts({ limit: MAX_ACCOUNTS });
    const accountIds = accounts.map(a => a.accountId);
    // Sequential: temp cleanup must complete before Drive metadata reconciliation
    // so cleanup counts are not lost to a concurrent inspectAccount race.
    const storage = await this.#gateway.reconcileUsage();
    const drive = await this.#drive.reconcileMetadata(accountIds);
    const chain = await this.#audit.verify();
    await this.#audit.append({
      actorRealm: actor?.realm ?? 'admin', actorId: actor?.actorId ?? null,
      action: 'control.reconciliation_run', targetType: 'system', targetId: null,
      detail: {
        staleTempsRemoved: storage.cleanedTemps,
        repairedEntries: drive.repairedEntries,
        accounts: storage.accounts,
      },
    });
    return { storage, drive, auditChain: chain };
  }
}
