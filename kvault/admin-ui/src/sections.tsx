import { useState } from 'react';
import { api } from './api';
import type { AdminMe, AuditEntry, Device, Session } from './types';
import { Badge, Card, can, formatBytes, formatTime, Loading, shortId, Stat, useResource } from './ui';
import type { ConfirmRequest, Toast } from './ui';

export type SectionProps = {
  me: AdminMe;
  onToast: (toast: Toast) => void;
  confirm: (request: ConfirmRequest) => void;
};

export function OverviewSection({ me, onToast, confirm }: SectionProps) {
  const overview = useResource(() => api.overview());
  const health = useResource(() => api.health());
  if (overview.loading || health.loading) return <Loading error={overview.error || health.error} />;
  const totals = overview.data?.totals;
  if (!totals || !health.data) return <Loading error={overview.error || health.error} />;
  return (
    <>
      <div className="topbar">
        <div>
          <h2>Ecosystem Overview</h2>
          <div className="subtitle">Live development control plane · derived from authoritative local state</div>
        </div>
        <div className="topbar-actions">
          <Badge kind={health.data.auditChain.valid ? 'ok' : 'bad'}>
            Audit chain {health.data.auditChain.valid ? 'verified' : 'INTEGRITY FAILURE'}
          </Badge>
          <button onClick={() => { overview.reload(); health.reload(); }}>Refresh</button>
        </div>
      </div>
      <div className="banner">Development-only prototype: no real user data, no production deployment, no plaintext or key material on this console.</div>
      <div className="stats">
        <Stat label="Accounts" value={totals.accounts} foot={`${totals.activeAccounts} active · ${totals.disabledAccounts} disabled`} />
        <Stat label="Verified / MFA" value={`${totals.verifiedAccounts} / ${totals.mfaAccounts}`} foot="Email verified / authenticator enrolled" />
        <Stat label="Administrators" value={totals.administrators} foot={`${totals.activeAdministrators} active · mandatory MFA`} />
        <Stat label="Devices" value={totals.activeDevices} foot={`${totals.devices} total enrolled`} />
        <Stat label="Active sessions" value={totals.activeUserSessions} foot={`${totals.activeAdminSessions} administrator sessions`} />
        <Stat label="Stored objects" value={totals.storageObjects} foot={`${totals.storageBytes ? formatBytes(totals.storageBytes) : '0 B'} across ${totals.storageAccounts} namespaces`} />
        <Stat label="Audit events" value={totals.auditEntries} foot="Hash-chained append-only log" />
      </div>
      <div className="grid-2">
        <Card title="Service Health">
          <div className="kv">
            <span>Status</span><span><Badge kind={health.data.status === 'ok' ? 'ok' : 'bad'}>{health.data.status}</Badge></span>
            <span>Environment</span><span>{health.data.environment}</span>
            <span>Observed at</span><span>{formatTime(health.data.at)}</span>
            <span>System quota ceiling</span><span>{formatBytes(totals.systemQuotaBytes)}</span>
            <span>Audit chain</span><span>{health.data.auditChain.entries} entries · {health.data.auditChain.valid ? 'valid' : 'invalid'}</span>
          </div>
        </Card>
        <Card title="Your Administrator Session">
          <div className="kv">
            <span>Administrator</span><span>{me.admin.email}</span>
            <span>Role</span><span>{me.admin.role}</span>
            <span>MFA verified</span><span><Badge kind={me.mfa ? 'ok' : 'bad'}>{me.mfa ? 'Required & enforced' : 'Missing'}</Badge></span>
            <span>Permissions</span><span>{me.permissions.length} granted (deny-by-default)</span>
            <span>Session expires</span><span>{formatTime(me.expiresAt)}</span>
          </div>
          <h4>Granted permissions</h4>
          <div className="small mono muted">{me.permissions.join(' · ')}</div>
        </Card>
      </div>
      {can(me, 'quotas:manage') && (
        <Card title="Consistency Maintenance">
          <p className="small muted" style={{ marginTop: 0 }}>
            Rebuild cached usage accounting from published .kv files, remove abandoned crash temp files,
            and reconcile Drive control metadata against authoritative storage.
          </p>
          <button onClick={() => confirm({
            title: 'Run consistency reconciliation?',
            description: 'This repairs local cached accounting and Drive metadata from published objects. No user objects are read, decrypted or deleted.',
            phrase: 'RECONCILE',
            danger: false,
            action: async () => {
              const result = await api.reconcile();
              overview.reload();
              health.reload();
              onToast({ kind: 'success', text: `Reconciled ${result.storage.accounts} namespaces; ${result.storage.cleanedTemps} stale temp files and ${result.drive.repairedEntries} metadata entries repaired.` });
              return `Reconciliation complete (${result.drive.repairedEntries} metadata repairs).`;
            },
          })}>Run reconciliation</button>
        </Card>
      )}
    </>
  );
}

export function UsersSection({ me, onToast, confirm }: SectionProps) {
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [selected, setSelected] = useState<string>('');
  const accounts = useResource(() => api.accounts({ search, status, limit: 100 }), [search, status]);
  const detail = useResource(() => selected ? api.account(selected) : Promise.resolve(null), [selected]);

  const withAccount = (title: string, description: string, phrase: string,
    action: () => Promise<string>) => confirm({
    title, description, phrase, danger: true,
    action: async () => {
      const message = await action();
      accounts.reload();
      detail.reload();
      onToast({ kind: 'success', text: message });
      return message;
    },
  });

  return (
    <>
      <div className="topbar">
        <div><h2>User Management</h2><div className="subtitle">Sanitized account metadata only · no passwords, keys or recovery codes</div></div>
        <button onClick={() => { accounts.reload(); detail.reload(); }}>Refresh</button>
      </div>
      <div className="toolbar">
        <input placeholder="Search email, name or ID" value={search} onChange={e => setSearch(e.target.value)} />
        <select value={status} onChange={e => setStatus(e.target.value)}>
          <option value="">All statuses</option>
          <option value="active">Active</option>
          <option value="disabled">Disabled</option>
        </select>
        <span className="small muted">{accounts.data?.total ?? 0} registered accounts</span>
      </div>
      {accounts.loading ? <Loading /> : accounts.error ? <Loading error={accounts.error} /> : (
        <div className="table-wrap">
          <table>
            <thead><tr>
              <th>Account</th><th>Status</th><th>Verification</th><th>MFA</th>
              <th>Storage</th><th>Devices</th><th>Sessions</th><th>Actions</th>
            </tr></thead>
            <tbody>
              {!accounts.data?.accounts.length && <tr><td colSpan={8} className="empty">No accounts match the current filter.</td></tr>}
              {accounts.data?.accounts.map(account => (
                <tr key={account.accountId} className={selected === account.accountId ? 'selected' : ''}>
                  <td>
                    <button className="ghost" onClick={() => setSelected(account.accountId)} style={{ padding: 0, fontWeight: 600 }}>{account.email}</button>
                    <div className="mono muted">{shortId(account.accountId)}</div>
                  </td>
                  <td><Badge kind={account.status === 'active' ? 'ok' : 'bad'}>{account.status}</Badge></td>
                  <td>{account.emailVerifiedAt ? 'Verified' : 'Pending'}</td>
                  <td><Badge kind={account.mfaEnabled ? 'ok' : 'warn'}>{account.mfaEnabled ? 'Enabled' : 'Off'}</Badge></td>
                  <td>{formatBytes(account.usageBytes)} / {formatBytes(account.quotaBytes)}</td>
                  <td>{account.deviceCount ?? 0}</td>
                  <td>{account.activeSessions ?? 0}</td>
                  <td><div className="actions">
                    {account.status === 'active' && can(me, 'accounts:disable') && (
                      <button className="danger small" onClick={() => withAccount(
                        `Disable ${account.email}?`,
                        'The account will be disabled, all devices revoked and all user sessions invalidated.',
                        'DISABLE', async () => {
                          await api.setAccountStatus(account.accountId, 'disabled');
                          return `Disabled ${account.email}; credentials and sessions invalidated.`;
                        })}>Disable</button>
                    )}
                    {account.status === 'disabled' && can(me, 'accounts:enable') && (
                      <button className="small" onClick={() => withAccount(
                        `Enable ${account.email}?`,
                        'The account may sign in again on a new device and verify MFA.',
                        'ENABLE', async () => {
                          await api.setAccountStatus(account.accountId, 'active');
                          return `Enabled ${account.email}.`;
                        })}>Enable</button>
                    )}
                    {can(me, 'sessions:revoke') && (
                      <button className="small" onClick={() => withAccount(
                        'Revoke all user sessions?',
                        `All active user sessions for ${account.email} will be terminated immediately.`,
                        'REVOKE', async () => {
                          const result = await api.revokeAccountSessions(account.accountId);
                          return `Revoked ${result.revoked} user session(s).`;
                        })}>Revoke sessions</button>
                    )}
                  </div></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected && detail.data && (
        <Card title={`Account detail · ${detail.data.account.email}`}>
          <div className="kv">
            <span>Account ID</span><span className="mono">{detail.data.account.accountId}</span>
            <span>Status</span><span>{detail.data.account.status}</span>
            <span>Display name</span><span>{detail.data.account.displayName || '—'}</span>
            <span>Created</span><span>{formatTime(detail.data.account.createdAt)}</span>
            <span>Last updated</span><span>{formatTime(detail.data.account.updatedAt)}</span>
            <span>Recovery codes remaining</span><span>{detail.data.account.recoveryCodesRemaining}</span>
            <span>Quota / used</span><span>{formatBytes(detail.data.storage.quotaBytes)} / {formatBytes(detail.data.storage.usageBytes)}</span>
            <span>Objects (kinds)</span><span>{detail.data.storage.objectCount} · {JSON.stringify(detail.data.storage.objectKinds)}</span>
            <span>Manifest version</span><span>{detail.data.storage.manifestVersion} {detail.data.storage.manifestPresent ? '(present)' : '(absent)'}</span>
          </div>
          <h4>Enrolled devices ({detail.data.devices.length})</h4>
          <div className="small muted">{detail.data.devices.length
            ? detail.data.devices.map(d => `${d.label} (${d.revokedAt ? 'revoked' : 'active'}, ${shortId(d.deviceId)})`).join(' · ')
            : 'None enrolled'}</div>
          <h4>Active user sessions ({detail.data.sessions.length})</h4>
          <div className="small muted">{detail.data.sessions.length
            ? detail.data.sessions.map(s => `${shortId(s.deviceId)} expires ${formatTime(s.expiresAt)}`).join(' · ')
            : 'None active'}</div>
        </Card>
      )}
    </>
  );
}

export function StorageSection({ me, onToast, confirm }: SectionProps) {
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const storage = useResource(() => api.storage());
  if (storage.loading) return <Loading />;
  if (storage.error) return <Loading error={storage.error} />;
  const data = storage.data;
  if (!data) return <Loading />;
  return (
    <>
      <div className="topbar">
        <div><h2>Storage Analytics &amp; Quotas</h2><div className="subtitle">Authoritative published-byte accounting · opaque object metadata only</div></div>
        <button onClick={() => confirm({
          title: 'Reconcile storage accounting?',
          description: 'Rebuilds cached usage from published .kv files and repairs control metadata after local crashes.',
          phrase: 'RECONCILE',
          action: async () => {
            const result = await api.reconcile();
            storage.reload();
            const text = `Reconciled ${result.storage.accounts} namespaces; ${result.storage.cleanedTemps} stale temps removed.`;
            onToast({ kind: 'success', text });
            return text;
          },
        })}>Reconcile accounting</button>
      </div>
      <div className="stats">
        <Stat label="Allocated quota" value={formatBytes(data.totals.quotaBytes)} foot="Sum of per-account ceilings" />
        <Stat label="Used storage" value={formatBytes(data.totals.usageBytes)} foot="Authoritative published envelope bytes" />
        <Stat label="Objects" value={data.totals.objects} foot="Published .kv objects" />
        <Stat label="System ceiling" value={formatBytes(data.systemQuotaBytes)} foot={`Default per account: ${formatBytes(data.defaultQuotaBytes)}`} />
      </div>
      <div className="table-wrap" style={{ marginTop: 18 }}>
        <table>
          <thead><tr>
            <th>Account</th><th>Usage / Quota</th><th>Objects</th><th>Kinds</th><th>Manifest</th><th>Key slots</th><th>Allocation</th>
          </tr></thead>
          <tbody>
            {!data.accounts.length && <tr><td colSpan={7} className="empty">No registered accounts yet.</td></tr>}
            {data.accounts.map(row => {
              const pct = row.quotaBytes > 0 ? Math.min(100, Math.round((row.usageBytes / row.quotaBytes) * 100)) : 0;
              const draft = drafts[row.accountId] ?? String(row.quotaBytes);
              return (
                <tr key={row.accountId}>
                  <td className="mono">{shortId(row.accountId)}</td>
                  <td>
                    <div>{formatBytes(row.usageBytes)} / {formatBytes(row.quotaBytes)} ({pct}%)</div>
                    <div className={`bar ${pct >= 95 ? 'full' : ''}`} style={{ marginTop: 6 }}><div style={{ width: `${pct}%` }} /></div>
                  </td>
                  <td>{row.objectCount}</td>
                  <td className="small muted">{Object.entries(row.objectKinds).filter(([, v]) => v > 0).map(([k, v]) => `${k}:${v}`).join(' · ') || '—'}</td>
                  <td>v{row.manifestVersion} {row.manifestPresent ? 'present' : 'absent'}</td>
                  <td>{row.keySlotCount}</td>
                  <td>{can(me, 'quotas:manage') && (
                    <div className="quota-form">
                      <input type="number" min={256} max={1073741824} value={draft}
                        onChange={e => setDrafts(prev => ({ ...prev, [row.accountId]: e.target.value }))} aria-label="Quota bytes" />
                      <button className="small" onClick={() => confirm({
                        title: 'Update account quota?',
                        description: `Set byte ceiling for account ${row.accountId} to ${draft} bytes. Existing published objects are never read or modified.`,
                        phrase: 'UPDATE',
                        action: async () => {
                          const quotaBytes = Number(draft);
                          await api.setQuota(row.accountId, quotaBytes);
                          const text = `Quota for ${shortId(row.accountId)} set to ${formatBytes(quotaBytes)}.`;
                          storage.reload();
                          onToast({ kind: 'success', text });
                          return text;
                        },
                      })}>Apply</button>
                    </div>
                  )}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}

export function DevicesSection({ me, onToast, confirm }: SectionProps) {
  const [tab, setTab] = useState<'devices' | 'sessions'>('devices');
  const [realm, setRealm] = useState('');
  const devices = useResource(() => api.devices());
  const sessions = useResource(() => api.sessions(realm), [realm]);
  const activeTab = tab;

  const revokeDevice = (device: Device) => confirm({
    title: 'Revoke device and its sessions?',
    description: `Device "${device.label}" (${shortId(device.deviceId)}) for account ${shortId(device.accountId)} will be revoked and its bound user sessions terminated.`,
    phrase: 'REVOKE',
    danger: true,
    action: async () => {
      const result = await api.revokeDevice(device.accountId, device.deviceId);
      devices.reload(); sessions.reload();
      const text = `Device revoked; ${result.sessionsRevoked} session(s) terminated.`;
      onToast({ kind: 'success', text });
      return text;
    },
  });

  return (
    <>
      <div className="topbar">
        <div><h2>Devices &amp; Sessions</h2><div className="subtitle">Device-bound, realm-separated operational inventories · no tokens or hashes exposed</div></div>
        <button onClick={() => { devices.reload(); sessions.reload(); }}>Refresh</button>
      </div>
      <div className="tabs">
        <button className={activeTab === 'devices' ? 'active' : ''} onClick={() => setTab('devices')}>Devices</button>
        <button className={activeTab === 'sessions' ? 'active' : ''} onClick={() => setTab('sessions')}>Sessions</button>
      </div>
      {activeTab === 'devices' ? (devices.loading ? <Loading /> : devices.error ? <Loading error={devices.error} /> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Device</th><th>Account</th><th>Label</th><th>User agent</th><th>Last seen</th><th>Sessions</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody>
              {!devices.data?.devices.length && <tr><td colSpan={8} className="empty">No enrolled devices.</td></tr>}
              {devices.data?.devices.map(device => (
                <tr key={device.deviceId}>
                  <td className="mono">{shortId(device.deviceId)}</td>
                  <td className="mono">{shortId(device.accountId)}</td>
                  <td>{device.label}</td>
                  <td className="small muted">{device.userAgent ?? '—'}</td>
                  <td>{formatTime(device.lastSeenAt)}</td>
                  <td>{device.activeSessions ?? 0}</td>
                  <td><Badge kind={device.revokedAt ? 'bad' : 'ok'}>{device.revokedAt ? 'Revoked' : 'Active'}</Badge></td>
                  <td>{!device.revokedAt && can(me, 'devices:revoke') && (
                    <button className="danger small" onClick={() => revokeDevice(device)}>Revoke</button>
                  )}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )) : (
        <>
          <div className="toolbar">
            <select value={realm} onChange={e => setRealm(e.target.value)}>
              <option value="">All realms</option>
              <option value="user">User</option>
              <option value="admin">Admin</option>
            </select>
            {can(me, 'sessions:revoke') && (
              <button className="danger" onClick={() => confirm({
                title: 'Revoke ALL user sessions?',
                description: 'Every active user session across all accounts will be terminated. Administrator sessions are unaffected.',
                phrase: 'REVOKE ALL',
                danger: true,
                action: async () => {
                  const result = await api.revokeAllUserSessions();
                  sessions.reload(); devices.reload();
                  const text = `Revoked ${result.revoked} user session(s) across the ecosystem.`;
                  onToast({ kind: 'success', text });
                  return text;
                },
              })}>Revoke all user sessions</button>
            )}
          </div>
          {sessions.loading ? <Loading /> : sessions.error ? <Loading error={sessions.error} /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Realm</th><th>Account</th><th>Device</th><th>Role</th><th>MFA</th><th>Authenticated</th><th>Expires</th></tr></thead>
                <tbody>
                  {!sessions.data?.sessions.length && <tr><td colSpan={7} className="empty">No active sessions for this filter.</td></tr>}
                  {sessions.data?.sessions.map((session: Session, index) => (
                    <tr key={`${session.accountId}-${session.expiresAt}-${index}`}>
                      <td><Badge kind={session.realm === 'admin' ? 'warn' : 'neutral'}>{session.realm}</Badge></td>
                      <td className="mono">{shortId(session.accountId)}</td>
                      <td className="mono">{shortId(session.deviceId)}</td>
                      <td>{session.role ?? '—'}</td>
                      <td><Badge kind={session.mfa ? 'ok' : 'warn'}>{session.mfa ? 'Yes' : 'No'}</Badge></td>
                      <td>{formatTime(session.authTime)}</td>
                      <td>{formatTime(session.expiresAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </>
  );
}

export function SecuritySection() {
  const security = useResource(() => api.security());
  if (security.loading) return <Loading />;
  if (security.error) return <Loading error={security.error} />;
  const data = security.data;
  if (!data) return <Loading />;
  return (
    <>
      <div className="topbar">
        <div><h2>Security Center</h2><div className="subtitle">Mandatory administrator MFA, deny-by-default permissions and posture telemetry</div></div>
        <button onClick={security.reload}>Refresh</button>
      </div>
      <div className="stats">
        <Stat label="Admin MFA" value="Mandatory" foot="Password + TOTP or single-use recovery code" />
        <Stat label="User MFA enrolled" value={data.posture.userMfaEnrolled} foot={`${data.posture.userMfaPending} active users without MFA`} />
        <Stat label="Locked accounts" value={data.posture.lockedUserAccounts} foot="Temporary rate-limit lockouts" />
        <Stat label="Devices" value={data.posture.activeDevices} foot={`${data.posture.revokedDevices} revoked`} />
        <Stat label="Active sessions" value={data.posture.activeUserSessions} foot={`${data.posture.activeAdminSessions} administrator sessions`} />
        <Stat label="Audit chain" value={data.posture.auditChainValid ? 'Valid' : 'INVALID'} foot={`${data.posture.auditEntries} entries`} />
      </div>
      <div className="grid-2">
        <Card title="Administrator Roster">
          <div className="table-wrap">
            <table>
              <thead><tr><th>Email</th><th>Role</th><th>Status</th><th>MFA</th></tr></thead>
              <tbody>
                {data.administrators.map(admin => (
                  <tr key={admin.adminId}>
                    <td>{admin.email}</td><td>{admin.role}</td>
                    <td><Badge kind={admin.status === 'active' ? 'ok' : 'bad'}>{admin.status}</Badge></td>
                    <td><Badge kind={admin.mfaEnrolled ? 'ok' : 'bad'}>{admin.mfaEnrolled ? 'Enrolled' : 'Pending'}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
        <Card title="Role Permission Matrix">
          {Object.entries(data.roles).map(([role, permissions]) => (
            <div key={role} style={{ marginBottom: 12 }}>
              <div className="small" style={{ fontWeight: 600, color: 'var(--text)' }}>{role}</div>
              <div className="mono muted">{permissions.join(' · ')}</div>
            </div>
          ))}
        </Card>
      </div>
      <div className="grid-2">
        <Card title="Recent Administrator Actions">
          {data.recentAdminActions.length ? data.recentAdminActions.map(entry => (
            <AuditLine key={entry.seq} entry={entry} />
          )) : <div className="small muted">No administrator actions recorded yet.</div>}
        </Card>
        <Card title="Recent Denied Events">
          {data.recentDeniedActions.length ? data.recentDeniedActions.map(entry => (
            <AuditLine key={entry.seq} entry={entry} />
          )) : <div className="small muted">No denied events recorded.</div>}
        </Card>
      </div>
    </>
  );
}

function AuditLine({ entry }: { entry: AuditEntry }) {
  return (
    <div className="small" style={{ padding: '7px 0', borderBottom: '1px solid var(--line)' }}>
      <span className="mono muted">#{entry.seq}</span> <strong>{entry.action}</strong>{' '}
      <Badge kind={entry.outcome === 'denied' ? 'bad' : 'neutral'}>{entry.outcome}</Badge>{' '}
      <span className="muted">{entry.actorRealm}/{shortId(entry.actorId)} · {formatTime(entry.ts)}</span>
    </div>
  );
}

export function HealthSection() {
  const health = useResource(() => api.health());
  const settings = useResource(() => api.settings());
  if (health.loading || settings.loading) return <Loading error={health.error || settings.error} />;
  const h = health.data;
  const s = settings.data;
  if (!h || !s) return <Loading error={health.error || settings.error} />;
  return (
    <>
      <div className="topbar">
        <div><h2>Service Health</h2><div className="subtitle">Real local service status and control-plane configuration</div></div>
        <button onClick={() => { health.reload(); settings.reload(); }}>Refresh</button>
      </div>
      <div className="stats">
        <Stat label="Service" value={<Badge kind={h.status === 'ok' ? 'ok' : 'bad'}>{h.status}</Badge>} foot="kinetik-id development API" />
        <Stat label="Environment" value={h.environment} foot="Production composition root refused" />
        <Stat label="Audit chain" value={h.auditChain.valid ? 'Valid' : 'INVALID'} foot={`${h.auditChain.entries} hash-chained events`} />
        <Stat label="Active sessions" value={h.totals.activeUserSessions} foot={`${h.totals.activeAdminSessions} administrator`} />
        <Stat label="Namespaces" value={h.totals.storageAccounts} foot={`${h.totals.storageObjects} published objects`} />
      </div>
      <div className="grid-2">
        <Card title="Effective Limits">
          <div className="kv">
            {Object.entries(s.limits).map(([key, value]) => (
              <div key={key} style={{ display: 'contents' }}>
                <span>{key}</span><span className="mono">{key.toLowerCase().includes('bytes') ? formatBytes(value) : value}</span>
              </div>
            ))}
          </div>
        </Card>
        <Card title="Enforced Controls">
          <ul className="policy-list">
            {Object.entries(s.securityPolicy).map(([key, value]) => (
              <li key={key}><span>{key}</span><Badge kind={value ? 'ok' : 'bad'}>{value ? 'enforced' : 'off'}</Badge></li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}

export function AuditSection() {
  const [search, setSearch] = useState('');
  const [action, setAction] = useState('');
  const [realm, setRealm] = useState('');
  const [limit, setLimit] = useState('100');
  const audit = useResource(() => api.audit({ search, action, realm, limit: Number(limit) }), [search, action, realm, limit]);
  return (
    <>
      <div className="topbar">
        <div><h2>Audit Logs</h2><div className="subtitle">Tamper-evident hash chain · searchable operational events · secrets excluded</div></div>
        <div className="topbar-actions">
          {audit.data && <Badge kind={audit.data.chain.valid ? 'ok' : 'bad'}>Chain {audit.data.chain.valid ? 'valid' : 'invalid'} ({audit.data.chain.entries})</Badge>}
          <button onClick={audit.reload}>Refresh</button>
        </div>
      </div>
      <div className="toolbar">
        <input placeholder="Search action, actor or target" value={search} onChange={e => setSearch(e.target.value)} />
        <input placeholder="Action contains" value={action} onChange={e => setAction(e.target.value)} />
        <select value={realm} onChange={e => setRealm(e.target.value)}>
          <option value="">All realms</option>
          <option value="admin">admin</option>
          <option value="user">user</option>
          <option value="system">system</option>
        </select>
        <select value={limit} onChange={e => setLimit(e.target.value)}>
          <option value="50">Latest 50</option>
          <option value="100">Latest 100</option>
          <option value="250">Latest 250</option>
          <option value="1000">Latest 1000</option>
        </select>
        <span className="small muted">{audit.data?.entries.length ?? 0} matching events</span>
      </div>
      {audit.loading ? <Loading /> : audit.error ? <Loading error={audit.error} /> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Seq</th><th>Timestamp</th><th>Realm / Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>Detail</th></tr></thead>
            <tbody>
              {!audit.data?.entries.length && <tr><td colSpan={7} className="empty">No audit events match the current filter.</td></tr>}
              {audit.data?.entries.map(entry => (
                <tr key={entry.seq}>
                  <td className="mono">{entry.seq}</td>
                  <td>{formatTime(entry.ts)}</td>
                  <td>{entry.actorRealm} / <span className="mono">{shortId(entry.actorId)}</span></td>
                  <td><strong>{entry.action}</strong></td>
                  <td className="small">{entry.targetType ?? '—'} <span className="mono muted">{shortId(entry.targetId)}</span></td>
                  <td><Badge kind={entry.outcome === 'denied' ? 'bad' : 'neutral'}>{entry.outcome}</Badge></td>
                  <td className="mono muted">{Object.keys(entry.detail ?? {}).length ? JSON.stringify(entry.detail) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

export function SettingsSection() {
  const settings = useResource(() => api.settings());
  if (settings.loading) return <Loading />;
  if (settings.error) return <Loading error={settings.error} />;
  const data = settings.data;
  if (!data) return <Loading />;
  return (
    <>
      <div className="topbar">
        <div><h2>Administration Settings</h2><div className="subtitle">Effective read-only policy and configuration from the development composition root</div></div>
        <button onClick={settings.reload}>Refresh</button>
      </div>
      <div className="grid-2">
        <Card title="Security Policy">
          <ul className="policy-list">
            {Object.entries(data.securityPolicy).map(([key, value]) => (
              <li key={key}><span>{key}</span><Badge kind={value ? 'ok' : 'bad'}>{value ? 'enforced' : 'off'}</Badge></li>
            ))}
          </ul>
        </Card>
        <Card title="Runtime Limits">
          <div className="kv">
            {Object.entries(data.limits).map(([key, value]) => (
              <div key={key} style={{ display: 'contents' }}>
                <span>{key}</span><span className="mono">{key.toLowerCase().includes('bytes') ? formatBytes(value) : value}</span>
              </div>
            ))}
          </div>
        </Card>
      </div>
      <Card title="Administrator Permissions (Deny by Default)">
        {Object.entries(data.roles).map(([role, permissions]) => (
          <div key={role} style={{ marginBottom: 12 }}>
            <div className="small" style={{ fontWeight: 600, color: 'var(--text)' }}>{role}</div>
            <div className="mono muted">{permissions.join(' · ')}</div>
          </div>
        ))}
        <h4>Development notes</h4>
        <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
          {data.notes.map(note => <li key={note}>{note}</li>)}
        </ul>
      </Card>
    </>
  );
}
