import { fromBase64, toBase64 } from './crypto';

export type DriveState = {
  manifestObjectId: string;
  manifestVersion: number;
  keySlots: KeySlot[];
  objects: number;
  quotaBytes: number;
  usageBytes: number;
  availableBytes: number;
};

export type KeySlot = { slotId: string; objectId: string; label: string; createdAt: number };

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

export class ApiClient {
  #csrf = '';
  setCsrf(token: string): void { this.#csrf = token; }

  async #request(path: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    if (init.method && init.method !== 'GET' && this.#csrf) headers.set('x-kinetik-csrf', this.#csrf);
    const response = await fetch(path, { ...init, headers, credentials: 'same-origin' });
    if (!response.ok) {
      let code = 'INTERNAL';
      let message = `Request failed (${response.status})`;
      try {
        const body = await response.json() as { error?: { code?: string; message?: string } };
        if (body.error?.code) code = body.error.code;
        if (body.error?.message) message = body.error.message;
      } catch { /* non-JSON error */ }
      throw new ApiError(response.status, code, message);
    }
    return response;
  }

  async json<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
    const response = await this.#request(path, {
      method,
      headers: body === undefined ? undefined : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return response.json() as Promise<T>;
  }

  async binary(path: string): Promise<Uint8Array | null> {
    const response = await this.#request(path);
    if (response.status === 404) return null;
    return new Uint8Array(await response.arrayBuffer());
  }

  // XMLHttpRequest exposes upload progress events, which fetch does not.
  upload(path: string, data: Uint8Array, headers: Record<string, string>,
    onProgress?: (percent: number) => void, method = 'PUT'): Promise<void> {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open(method, path, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader('content-type', 'application/vnd.kinetik.kvault+binary');
      for (const [key, value] of Object.entries(headers)) xhr.setRequestHeader(key, value);
      if (this.#csrf) xhr.setRequestHeader('x-kinetik-csrf', this.#csrf);
      xhr.upload.onprogress = event => {
        if (event.lengthComputable && onProgress) onProgress(Math.round((event.loaded / event.total) * 100));
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          onProgress?.(100);
          resolve();
        } else {
          let code = 'INTERNAL';
          let message = `Upload failed (${xhr.status})`;
          try {
            const body = JSON.parse(xhr.responseText) as { error?: { code?: string; message?: string } };
            if (body.error?.code) code = body.error.code;
            if (body.error?.message) message = body.error.message;
          } catch { /* ignore */ }
          reject(new ApiError(xhr.status, code, message));
        }
      };
      xhr.onerror = () => reject(new Error('Network error during upload'));
      xhr.send(data as unknown as XMLHttpRequestBodyInit);
    });
  }

  async register(email: string, password: string): Promise<{ verificationChallengeId: string }> {
    return this.json('/v1/auth/register', 'POST', { email, password });
  }

  async verifyEmail(challengeId: string, code: string): Promise<unknown> {
    return this.json('/v1/auth/verify-email', 'POST', { challengeId, code });
  }

  async devOutbox(email: string): Promise<{ messages: Array<{ kind: string; code?: string }> }> {
    return this.json(`/v1/dev/outbox?destination=${encodeURIComponent(email)}`);
  }

  async login(email: string, password: string): Promise<{ accountId: string; csrfToken: string }> {
    const result = await this.json<{ accountId: string; csrfToken: string }>('/v1/auth/login', 'POST', { email, password });
    this.setCsrf(result.csrfToken);
    return result;
  }

  async me(): Promise<{ accountId: string }> {
    const result = await this.json<{
      account?: { accountId: string }; accountId?: string; csrfToken?: string | null;
    }>('/v1/auth/me');
    if (result.csrfToken) this.setCsrf(result.csrfToken);
    return { accountId: result.account?.accountId ?? result.accountId ?? '' };
  }

  async logout(): Promise<void> {
    await this.json('/v1/auth/logout', 'POST');
    this.setCsrf('');
  }

  state(): Promise<DriveState> { return this.json('/v1/drive/state'); }
  manifest(): Promise<Uint8Array | null> { return this.binary('/v1/drive/manifest'); }
  keySlots(): Promise<{ keySlots: KeySlot[] }> { return this.json('/v1/drive/key-slots'); }

  async putKeySlot(slotId: string, envelope: Uint8Array, label: string): Promise<KeySlot> {
    return this.json('/v1/drive/key-slots', 'POST', { slotId, label, envelope: toBase64(envelope) });
  }

  keySlot(slotId: string): Promise<Uint8Array | null> { return this.binary(`/v1/drive/key-slots/${slotId}`); }
  deleteKeySlot(slotId: string): Promise<unknown> { return this.json(`/v1/drive/key-slots/${slotId}`, 'DELETE'); }

  putManifest(envelope: Uint8Array, version: number, onProgress?: (percent: number) => void): Promise<DriveState> {
    return this.upload('/v1/drive/manifest', envelope,
      { 'x-kinetik-manifest-version': String(version) }, onProgress).then(() => this.state());
  }

  async putObject(objectId: string, envelope: Uint8Array, onProgress?: (percent: number) => void): Promise<{ objectId: string }> {
    await this.upload('/v1/drive/objects', envelope,
      { 'x-kinetik-object-id': objectId, 'x-kinetik-object-kind': 'file_version' }, onProgress, 'POST');
    return { objectId };
  }

  object(objectId: string): Promise<Uint8Array | null> { return this.binary(`/v1/drive/objects/${objectId}`); }
  deleteObject(objectId: string): Promise<unknown> { return this.json(`/v1/drive/objects/${objectId}`, 'DELETE'); }

  async outboxCode(email: string): Promise<string> {
    const box = await this.devOutbox(email);
    const message = box.messages.filter(m => m.kind === 'email_verification').at(-1);
    if (!message?.code) throw new Error('No verification code in the development outbox');
    return message.code;
  }
}

export function parseEnvelopeBase64(text: string): Uint8Array {
  return fromBase64(text);
}
