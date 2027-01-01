export type Admin = {
  adminId: string;
  email: string;
  role: string;
  status: string;
  mfaEnrolled: boolean;
  createdAt: number;
  updatedAt: number;
};

export type AdminMe = {
  admin: Admin;
  mfa: boolean;
  expiresAt: number;
  permissions: string[];
  csrfToken: string | null;
};

export type Overview = {
  generatedAt: number;
  totals: {
    accounts: number;
    activeAccounts: number;
    disabledAccounts: number;
    verifiedAccounts: number;
    mfaAccounts: number;
    administrators: number;
    activeAdministrators: number;
    devices: number;
    activeDevices: number;
    activeUserSessions: number;
    activeAdminSessions: number;
    storageAccounts: number;
    storageObjects: number;
    storageBytes: number;
    systemQuotaBytes: number;
    auditEntries: number;
    auditChainValid: boolean;
  };
};

export type Account = {
  accountId: string;
  email: string;
  displayName: string;
  status: string;
  emailVerifiedAt: number | null;
  mfaEnabled: boolean;
  recoveryCodesRemaining: number;
  createdAt: number;
  updatedAt: number;
  usageBytes?: number;
  quotaBytes?: number;
  objectCount?: number;
  deviceCount?: number;
  activeSessions?: number;
};

export type Device = {
  deviceId: string;
  accountId: string;
  label: string;
  userAgent: string | null;
  createdAt: number;
  lastSeenAt: number;
  revokedAt: number | null;
  activeSessions?: number;
};

export type Session = {
  accountId: string;
  expiresAt: number;
  realm: string;
  deviceId: string | null;
  mfa: boolean;
  role: string | null;
  authTime: number | null;
};

export type StorageRow = {
  accountId: string;
  quotaBytes: number;
  usageBytes: number;
  objectCount: number;
  objectKinds: { file_version: number; key_slot: number; manifest: number; unmanaged: number };
  manifestVersion: number;
  manifestPresent: boolean;
  keySlotCount: number;
};

export type StorageAnalytics = {
  systemQuotaBytes: number;
  defaultQuotaBytes: number;
  totals: { quotaBytes: number; usageBytes: number; objects: number };
  accounts: StorageRow[];
};

export type AuditEntry = {
  seq: number;
  ts: number;
  prevHash: string;
  hash: string;
  actorRealm: string;
  actorId: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  outcome: string;
  detail: Record<string, string | number | boolean | null>;
};

export type ChainStatus = { valid: boolean; entries: number };

export type SecurityPosture = {
  administrators: Admin[];
  roles: Record<string, string[]>;
  permissions: string[];
  posture: {
    mandatoryAdminMfa: boolean;
    realmSeparation: boolean;
    csrfProtection: boolean;
    userMfaEnrolled: number;
    userMfaPending: number;
    lockedUserAccounts: number;
    activeDevices: number;
    revokedDevices: number;
    activeUserSessions: number;
    activeAdminSessions: number;
    auditEntries: number;
    auditChainValid: boolean;
  };
  recentAdminActions: AuditEntry[];
  recentDeniedActions: AuditEntry[];
};

export type Settings = {
  environment: string;
  securityPolicy: Record<string, boolean>;
  limits: Record<string, number>;
  roles: Record<string, string[]>;
  permissions: string[];
  notes: string[];
};

export type Health = {
  status: string;
  environment: string;
  at: number;
  auditChain: ChainStatus;
  totals: Overview['totals'];
};

export type Reconciliation = {
  storage: { accounts: number; objects: number; bytes: number; cleanedTemps: number; repairedEntries: number };
  drive: { accounts: number; repairedEntries: number };
  auditChain: ChainStatus;
};

export type AccountDetail = {
  account: Account;
  devices: Device[];
  sessions: Session[];
  storage: StorageRow;
};
