import { useEffect, useRef, useState } from 'react';
import { api, ApiError } from './api';
import { AuditSection, DevicesSection, HealthSection, OverviewSection, SecuritySection, SettingsSection, StorageSection, UsersSection } from './sections';
import type { SectionProps } from './sections';
import type { AdminMe } from './types';
import { can, errorMessage } from './ui';
import type { ConfirmRequest, Toast } from './ui';

type Section = 'overview' | 'users' | 'storage' | 'devices' | 'security' | 'health' | 'audit' | 'settings';

const NAV: Array<{ id: Section; label: string; icon: string; permission: string | null }> = [
  { id: 'overview', label: 'Ecosystem Overview', icon: '◈', permission: 'service:health:read' },
  { id: 'users', label: 'User Management', icon: '◎', permission: 'accounts:read' },
  { id: 'storage', label: 'Storage & Quotas', icon: '▤', permission: 'quotas:manage' },
  { id: 'devices', label: 'Devices & Sessions', icon: '⛨', permission: 'sessions:read' },
  { id: 'security', label: 'Security Center', icon: '✦', permission: 'admins:read' },
  { id: 'health', label: 'Service Health', icon: '◉', permission: 'service:health:read' },
  { id: 'audit', label: 'Audit Logs', icon: '≡', permission: 'audit:read' },
  { id: 'settings', label: 'Administration Settings', icon: '⚙', permission: 'service:health:read' },
];

function Login({ onSuccess }: { onSuccess: (me: AdminMe) => void }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [recovery, setRecovery] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const me = await api.login(email, password, totpCode, recovery ? totpCode : '');
      if (!me.mfa) {
        setError('Administrator MFA is mandatory; enrollment is incomplete.');
        return;
      }
      onSuccess(me);
    } catch (err) {
      setError(err instanceof ApiError && err.code === 'MFA_REQUIRED'
        ? 'Valid administrator MFA code or recovery code is required.'
        : errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-screen">
      <form className="auth-card" onSubmit={submit}>
        <div className="brand">KINETIK CONTROL</div>
        <div className="brand-sub">Development Administrator Console</div>
        <h1>Authenticate</h1>
        <p className="small muted" style={{ margin: 0 }}>
          Separate administrator realm. Password plus authenticator MFA is mandatory on every login.
          Operational metadata only — user data and keys are never accessible here.
        </p>
        <label>Administrator email
          <input type="email" autoComplete="username" required value={email} onChange={e => setEmail(e.target.value)} />
        </label>
        <label>Password
          <input type="password" autoComplete="current-password" required value={password} onChange={e => setPassword(e.target.value)} />
        </label>
        <label>{recovery ? 'Single-use recovery code' : 'Authenticator code (TOTP)'}
          <input inputMode={recovery ? 'text' : 'numeric'} autoComplete="one-time-code" required
            value={totpCode} onChange={e => setTotpCode(e.target.value)} placeholder={recovery ? 'Recovery code' : '6 digits'} />
        </label>
        <button type="button" className="ghost small" style={{ alignSelf: 'flex-start', padding: 0 }}
          onClick={() => { setRecovery(!recovery); setTotpCode(''); }}>
          {recovery ? 'Use authenticator code instead' : 'Use a recovery code instead'}
        </button>
        {error && <div className="badge bad" style={{ justifyContent: 'center', padding: '9px 12px' }}>{error}</div>}
        <button className="primary" type="submit" disabled={busy}>{busy ? 'Verifying…' : 'Sign in with MFA'}</button>
        <p className="dev-note">Loopback development console · HttpOnly SameSite=Strict cookie session · CSRF-protected state changes.</p>
      </form>
    </div>
  );
}

function ConfirmDialog({ request, onDone }: { request: ConfirmRequest; onDone: () => void }) {
  const [phrase, setPhrase] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const needsPhrase = Boolean(request.phrase);
  const inputRef = useRef<HTMLInputElement>(null);
  useEffect(() => { inputRef.current?.focus(); }, []);

  async function accept() {
    setBusy(true);
    setError('');
    try {
      const message = await request.action();
      onDone();
      window.dispatchEvent(new CustomEvent('kinetik-control-toast', { detail: { kind: 'success', text: message } }));
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" role="dialog" aria-modal="true" aria-label={request.title}>
        <h3>{request.title}</h3>
        <p>{request.description}</p>
        {needsPhrase && (
          <label style={{ marginTop: 14 }}>Type <strong className="mono">{request.phrase}</strong> to confirm
            <input ref={inputRef} value={phrase} onChange={e => setPhrase(e.target.value)} autoComplete="off" />
          </label>
        )}
        {error && <div className="badge bad" style={{ marginTop: 12 }}>{error}</div>}
        <div className="modal-actions">
          <button onClick={onDone} disabled={busy}>Cancel</button>
          <button className={request.danger === false ? 'primary' : 'danger'} disabled={busy || (needsPhrase && phrase !== request.phrase)}
            onClick={accept}>{busy ? 'Working…' : 'Confirm'}</button>
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [me, setMe] = useState<AdminMe | null>(null);
  const [booting, setBooting] = useState(true);
  const [section, setSection] = useState<Section>('overview');
  const [toast, setToast] = useState<Toast | null>(null);
  const [confirmation, setConfirmation] = useState<ConfirmRequest | null>(null);

  useEffect(() => {
    api.me().then(setMe).catch(() => setMe(null)).finally(() => setBooting(false));
    const listener = (event: Event) => {
      const detail = (event as CustomEvent<Toast>).detail;
      if (detail?.text) setToast(detail);
    };
    window.addEventListener('kinetik-control-toast', listener);
    return () => window.removeEventListener('kinetik-control-toast', listener);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 5000);
    return () => window.clearTimeout(timer);
  }, [toast]);

  if (booting) return <div className="center-screen"><div className="spinner" /><span>Connecting to KINETIK ID…</span></div>;
  if (!me) return <Login onSuccess={setMe} />;

  const allowed = NAV.filter(item => !item.permission || can(me, item.permission));
  const active = allowed.find(item => item.id === section);
  const props: SectionProps = {
    me,
    onToast: setToast,
    confirm: setConfirmation,
  };
  const renderSection = () => {
    if (!active) return <div className="empty">Insufficient administrator permissions for this section.</div>;
    switch (active.id) {
      case 'overview': return <OverviewSection {...props} />;
      case 'users': return <UsersSection {...props} />;
      case 'storage': return <StorageSection {...props} />;
      case 'devices': return <DevicesSection {...props} />;
      case 'security': return <SecuritySection />;
      case 'health': return <HealthSection />;
      case 'audit': return <AuditSection />;
      case 'settings': return <SettingsSection />;
    }
  };

  return (
    <div className="workspace">
      <aside className="sidebar">
        <div className="sidebar-head">
          <div className="brand small">KINETIK CONTROL</div>
          <div className="brand-sub">Development · Admin Realm</div>
        </div>
        <nav className="nav-section" aria-label="Console sections">
          {allowed.map(item => (
            <button key={item.id} className={`nav-item ${active?.id === item.id ? 'active' : ''}`}
              onClick={() => setSection(item.id)}>
              <span><span className="nav-icon">{item.icon}</span>{item.label}</span>
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="small">
            <div style={{ color: 'var(--text)', fontWeight: 600 }}>{me.admin.email}</div>
            <div className="muted">{me.admin.role} · MFA verified</div>
          </div>
          <button className="small" onClick={async () => {
            await api.logout().catch(() => undefined);
            setMe(null);
          }}>Sign out</button>
        </div>
      </aside>
      <main className="main">{renderSection()}</main>
      {toast && <div className={`toast ${toast.kind}`}>{toast.text}</div>}
      {confirmation && <ConfirmDialog request={confirmation} onDone={() => setConfirmation(null)} />}
    </div>
  );
}
