import type {
  Account, AccountDetail, AdminMe, AuditEntry, ChainStatus, Device, Health,
  Overview, Reconciliation, SecurityPosture, Session, Settings, StorageAnalytics,
} from './types';

export class ApiError extends Error {
  code: string;
  status: number;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

// Cookie-session API client. All state-changing requests carry the CSRF token
// issued with the separate administrator session; no bearer tokens are stored
// in browser storage.
export class AdminApi {
  #csrf = '';
  setCsrf(token: string): void { this.#csrf = token; }
  clearCsrf(): void { this.#csrf = ''; }

  async #request(path: string, method = 'GET', body?: unknown): Promise<unknown> {
    const headers = new Headers();
    if (body !== undefined) headers.set('content-type', 'application/json');
    if (method !== 'GET' && this.#csrf) headers.set('x-kinetik-csrf', this.#csrf);
    const response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
    });
    if (!response.ok) {
      let code = 'INTERNAL';
      let message = `Request failed (${response.status})`;
      try {
        const parsed = await response.json() as { error?: { code?: string; message?: string } };
        if (parsed.error?.code) code = parsed.error.code;
        if (parsed.error?.message) message = parsed.error.message;
      } catch { /* non-JSON error */ }
      if (response.status === 401 || response.status === 403) this.clearCsrf();
      throw new ApiError(response.status, code, message);
    }
    return response.json();
  }

  async login(email: string, password: string, totpCode: string, recoveryCode: string): Promise<AdminMe> {
    const session = await this.#request('/v1/admin/login', 'POST', {
      email, password,
      ...(recoveryCode ? { recoveryCode } : { totpCode }),
    }) as { csrfToken?: string };
    if (session.csrfToken) this.setCsrf(session.csrfToken);
    return this.me();
  }

  async me(): Promise<AdminMe> {
    const result = await this.#request('/v1/admin/me') as AdminMe;
    if (result.csrfToken) this.setCsrf(result.csrfToken);
    return result;
  }

  async logout(): Promise<void> {
    await this.#request('/v1/admin/logout', 'POST');
    this.clearCsrf();
  }

  overview(): Promise<Overview> { return this.#request('/v1/admin/overview') as Promise<Overview>; }
  health(): Promise<Health> { return this.#request('/v1/admin/health') as Promise<Health>; }
  settings(): Promise<Settings> { return this.#request('/v1/admin/settings') as Promise<Settings>; }
  security(): Promise<SecurityPosture> { return this.#request('/v1/admin/security') as Promise<SecurityPosture>; }
  storage(): Promise<StorageAnalytics> { return this.#request('/v1/admin/storage') as Promise<StorageAnalytics>; }
  devices(): Promise<{ devices: Device[] }> { return this.#request('/v1/admin/devices') as Promise<{ devices: Device[] }>; }
  sessions(realm = ''): Promise<{ sessions: Session[] }> {
    const query = realm ? `?realm=${encodeURIComponent(realm)}` : '';
    return this.#request('/v1/admin/sessions' + query) as Promise<{ sessions: Session[] }>;
  }
  accounts(params: { search?: string; status?: string; limit?: number } = {}): Promise<{ accounts: Account[]; total: number }> {
    const query = new URLSearchParams();
    if (params.search) query.set('search', params.search);
    if (params.status) query.set('status', params.status);
    if (params.limit) query.set('limit', String(params.limit));
    const suffix = query.toString() ? '?' + query.toString() : '';
    return this.#request('/v1/admin/accounts' + suffix) as Promise<{ accounts: Account[]; total: number }>;
  }
  account(accountId: string): Promise<AccountDetail> {
    return this.#request(`/v1/admin/accounts/${accountId}`) as Promise<AccountDetail>;
  }
  audit(params: { search?: string; action?: string; realm?: string; limit?: number } = {}): Promise<{ entries: AuditEntry[]; chain: ChainStatus }> {
    const query = new URLSearchParams();
    if (params.search) query.set('search', params.search);
    if (params.action) query.set('action', params.action);
    if (params.realm) query.set('realm', params.realm);
    if (params.limit) query.set('limit', String(params.limit));
    const suffix = query.toString() ? '?' + query.toString() : '';
    return this.#request('/v1/admin/audit' + suffix) as Promise<{ entries: AuditEntry[]; chain: ChainStatus }>;
  }

  setAccountStatus(accountId: string, status: 'active' | 'disabled'): Promise<{ accountId: string; status: string }> {
    return this.#request(`/v1/admin/accounts/${accountId}/${status === 'disabled' ? 'disable' : 'enable'}`, 'POST') as Promise<{ accountId: string; status: string }>;
  }
  setQuota(accountId: string, quotaBytes: number): Promise<{ accountId: string; quotaBytes: number }> {
    return this.#request(`/v1/admin/accounts/${accountId}/quota`, 'POST', { quotaBytes }) as Promise<{ accountId: string; quotaBytes: number }>;
  }
  revokeDevice(accountId: string, deviceId: string): Promise<{ revoked: boolean; sessionsRevoked: number }> {
    return this.#request(`/v1/admin/accounts/${accountId}/devices/${deviceId}/revoke`, 'POST') as Promise<{ revoked: boolean; sessionsRevoked: number }>;
  }
  revokeAccountSessions(accountId: string): Promise<{ accountId: string; revoked: number }> {
    return this.#request(`/v1/admin/accounts/${accountId}/sessions/revoke`, 'POST') as Promise<{ accountId: string; revoked: number }>;
  }
  revokeAllUserSessions(): Promise<{ revoked: number }> {
    return this.#request('/v1/admin/sessions/revoke-user-all', 'POST') as Promise<{ revoked: number }>;
  }
  reconcile(): Promise<Reconciliation> {
    return this.#request('/v1/admin/maintenance/reconcile', 'POST') as Promise<Reconciliation>;
  }
}

export const api = new AdminApi();
