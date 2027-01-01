// Deny-by-default administrator RBAC. Admin permissions are strictly operational
// metadata; no role may read, decrypt, or issue sessions for user object storage.
export const ADMIN_ROLES = Object.freeze({
  'service-viewer': Object.freeze(['service:health:read', 'audit:read']),
  'account-operator': Object.freeze([
    'accounts:read', 'accounts:disable', 'accounts:enable',
    'devices:read', 'devices:revoke',
    'sessions:read', 'sessions:revoke',
    'quotas:manage', 'service:health:read',
  ]),
  'security-admin': Object.freeze([
    'accounts:read', 'accounts:disable', 'accounts:enable',
    'devices:read', 'devices:revoke',
    'sessions:read', 'sessions:revoke',
    'quotas:manage', 'audit:read', 'admins:read', 'service:health:read',
  ]),
});

export const ALL_ADMIN_PERMISSIONS = Object.freeze(
  [...new Set(Object.values(ADMIN_ROLES).flat())].sort()
);

// Fail closed if a future role grants data-plane access.
const FORBIDDEN_PATTERN = /object|file|plaintext|ciphertext|decrypt|key|storage|session:issue/i;
for (const permission of ALL_ADMIN_PERMISSIONS) {
  if (FORBIDDEN_PATTERN.test(permission)) {
    throw new Error(`Unsafe administrator permission: ${permission}`);
  }
}

export function hasPermission(role, permission) {
  if (typeof role !== 'string' || typeof permission !== 'string') return false;
  const granted = ADMIN_ROLES[role];
  return Array.isArray(granted) && granted.includes(permission);
}

export function validateRole(role) {
  if (typeof role !== 'string' || !Object.hasOwn(ADMIN_ROLES, role)) {
    throw new RangeError('Unknown administrator role');
  }
  return role;
}
