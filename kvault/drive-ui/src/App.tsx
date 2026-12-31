import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, type DriveState, type KeySlot } from './api';
import {
  base32Encode, deriveKekFromPassphrase, deriveKekFromRecoveryKey, fromBase64,
  generateRawKey, importAesKey, randomHex, seal, toBase64, unseal, unwrapMasterKey, wrapMasterKey,
  type AadScope,
} from './crypto';
import {
  addFileVersion, cloneManifest, createFile, createFolder, decryptMime, decryptName,
  deleteFileVersion, emptyManifest, encryptMime, encryptName, purgeTrash, restoreNode,
  setFavorite, trashNode, type FileNode, type FolderNode, type Manifest,
} from './manifest';

const api = new ApiClient();
const KEY_CACHE_PREFIX = 'kvault:master:';
const RECOVERY_LABEL = 'recovery-key';

type Phase = 'loading' | 'auth' | 'setup' | 'unlock' | 'drive';
type View = 'files' | 'favorites' | 'trash';
type Layout = 'grid' | 'list';
type Toast = { kind: 'info' | 'error' | 'success'; text: string };
type UploadProgress = { name: string; percent: number };

type DecodedFolder = FolderNode & { name: string };
type DecodedFile = FileNode & { name: string; mime: string; size: number };

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDate(ms: number): string {
  return new Date(ms).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

function parsePassphraseLabel(label: string): { salt: Uint8Array; iterations: number } | null {
  const parts = label.split(':');
  if (parts[0] !== 'passphrase' || parts.length !== 3) return null;
  try {
    return { salt: fromBase64(parts[1] ?? ''), iterations: Number(parts[2]) };
  } catch {
    return null;
  }
}

export function App() {
  const [phase, setPhase] = useState<Phase>('loading');
  const [accountId, setAccountId] = useState('');
  const [masterKey, setMasterKey] = useState<CryptoKey | null>(null);
  const [driveState, setDriveState] = useState<DriveState | null>(null);
  const [manifest, setManifest] = useState<Manifest | null>(null);
  const [keySlots, setKeySlots] = useState<KeySlot[]>([]);
  const [recoveryKeyOnce, setRecoveryKeyOnce] = useState('');
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<Toast | null>(null);
  const [view, setView] = useState<View>('files');
  const [layout, setLayout] = useState<Layout>('grid');
  const [folderId, setFolderId] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [uploads, setUploads] = useState<Record<string, UploadProgress>>({});
  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [unlockSecret, setUnlockSecret] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const fileInput = useRef<HTMLInputElement>(null);

  const notify = useCallback((kind: Toast['kind'], text: string) => setToast({ kind, text }), []);

  const cacheKey = useCallback((id: string) => KEY_CACHE_PREFIX + id, []);

  const activateMaster = useCallback(async (raw: Uint8Array, id: string) => {
    const key = await importAesKey(raw);
    sessionStorage.setItem(cacheKey(id), toBase64(raw));
    setMasterKey(key);
  }, [cacheKey]);

  const loadEncryptedManifest = useCallback(async (id: string, objectId: string, key: CryptoKey): Promise<Manifest> => {
    const envelope = await api.manifest();
    if (!envelope) return emptyManifest();
    const plain = await unseal(envelope, key, { accountId: id, objectId });
    const parsed = JSON.parse(new TextDecoder().decode(plain)) as Manifest;
    if (parsed.v !== 1 || !Array.isArray(parsed.folders) || !Array.isArray(parsed.files)) {
      throw new Error('Invalid encrypted manifest');
    }
    return parsed;
  }, []);

  // Drive manifest object ID is derived server-side and returned by /v1/drive/state.
  // Resolve state first, then load the manifest using that exact object ID.
  const loadWorkspace = useCallback(async (id: string, key: CryptoKey) => {
    const [state, slots] = await Promise.all([api.state(), api.keySlots()]);
    const loaded = await loadEncryptedManifest(id, state.manifestObjectId, key);
    setDriveState(state);
    setKeySlots(slots.keySlots);
    setManifest(loaded);
    setPhase('drive');
    return { state, manifest: loaded };
  }, [loadEncryptedManifest]);

  useEffect(() => {
    (async () => {
      try {
        const me = await api.me();
        if (!me.accountId) throw new Error('Unable to determine authenticated account');
        setAccountId(me.accountId);
        const cached = sessionStorage.getItem(cacheKey(me.accountId));
        if (cached) {
          try {
            const raw = fromBase64(cached);
            const key = await importAesKey(raw);
            setMasterKey(key);
            await loadWorkspace(me.accountId, key);
            return;
          } catch {
            sessionStorage.removeItem(cacheKey(me.accountId));
          }
        }
        const state = await api.state();
        setDriveState(state);
        setKeySlots(state.keySlots);
        setPhase(state.keySlots.length === 0 ? 'setup' : 'unlock');
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) setPhase('auth');
        else notify('error', error instanceof Error ? error.message : 'Unable to load session');
        if (!(error instanceof ApiError && error.status === 401)) setPhase('auth');
      }
    })();
  }, [cacheKey, loadWorkspace, notify]);

  async function handleAuth(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    try {
      if (authMode === 'register') {
        const registered = await api.register(email.trim(), password);
        const code = await api.outboxCode(email.trim());
        await api.verifyEmail(registered.verificationChallengeId, code);
      }
      const session = await api.login(email.trim(), password);
      setAccountId(session.accountId);
      const state = await api.state();
      setDriveState(state);
      setKeySlots(state.keySlots);
      setPhase(state.keySlots.length === 0 ? 'setup' : 'unlock');
    } catch (error) {
      notify('error', error instanceof Error ? error.message : 'Authentication failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleSetup(event: FormEvent) {
    event.preventDefault();
    if (!accountId || !driveState || passphrase.length < 14) {
      notify('error', 'Choose a recovery key and a passphrase of at least 14 characters');
      return;
    }
    setBusy(true);
    try {
      const raw = generateRawKey();
      const key = await importAesKey(raw);
      const recoveryKey = base32Encode(generateRawKey());
      const recoverySlotId = randomHex(16);
      const recoveryKek = await deriveKekFromRecoveryKey(recoveryKey);
      const recoveryEnvelope = await wrapMasterKey(raw, recoveryKek, { accountId, objectId: recoverySlotId });
      await api.putKeySlot(recoverySlotId, recoveryEnvelope, RECOVERY_LABEL);

      const salt = crypto.getRandomValues(new Uint8Array(16));
      const passSlotId = randomHex(16);
      const passKek = await deriveKekFromPassphrase(passphrase, salt);
      const passEnvelope = await wrapMasterKey(raw, passKek, { accountId, objectId: passSlotId });
      await api.putKeySlot(passSlotId, passEnvelope, `passphrase:${toBase64(salt)}:310000`);

      const empty = emptyManifest();
      const manifestEnvelope = await seal(
        new TextEncoder().encode(JSON.stringify(empty)), key,
        { accountId, objectId: driveState.manifestObjectId }
      );
      await api.putManifest(manifestEnvelope, driveState.manifestVersion);
      await activateMaster(raw, accountId);
      setRecoveryKeyOnce(recoveryKey);
      await loadWorkspace(accountId, key);
      notify('success', 'Vault created. Save your recovery key now — it cannot be shown again.');
    } catch (error) {
      notify('error', error instanceof Error ? error.message : 'Vault setup failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlock(event: FormEvent) {
    event.preventDefault();
    if (!accountId || !driveState) return;
    setBusy(true);
    try {
      const secret = unlockSecret.trim();
      const candidates = keySlots.map(async slot => {
        const envelope = await api.keySlot(slot.slotId);
        if (!envelope) return null;
        const scope = { accountId, objectId: slot.slotId };
        let kek: CryptoKey | null = null;
        if (slot.label === RECOVERY_LABEL && /^[A-Z2-7]{52}$/i.test(secret)) {
          kek = await deriveKekFromRecoveryKey(secret);
        } else {
          const passMeta = parsePassphraseLabel(slot.label);
          if (passMeta) kek = await deriveKekFromPassphrase(secret, passMeta.salt, passMeta.iterations);
        }
        if (!kek) return null;
        try {
          return await unwrapMasterKey(envelope, kek, scope);
        } catch {
          return null;
        }
      });
      const unwrapped = (await Promise.all(candidates)).find((item): item is Uint8Array => item !== null);
      if (!unwrapped) throw new Error('Recovery key or passphrase could not unlock any key slot');
      await activateMaster(unwrapped, accountId);
      await loadWorkspace(accountId, await importAesKey(unwrapped));
      setUnlockSecret('');
      notify('success', 'Vault unlocked');
    } catch (error) {
      notify('error', error instanceof Error ? error.message : 'Unlock failed');
    } finally {
      setBusy(false);
    }
  }

  const commitManifest = useCallback(async (next: Manifest, progressLabel?: string): Promise<boolean> => {
    if (!accountId || !driveState || !masterKey) return false;
    const envelope = await seal(
      new TextEncoder().encode(JSON.stringify(next)), masterKey,
      { accountId, objectId: driveState.manifestObjectId }
    );
    try {
      const result = await api.putManifest(envelope, driveState.manifestVersion,
        progressLabel ? percent => setUploads(prev => ({ ...prev, [progressLabel]: { name: progressLabel, percent } })) : undefined);
      setManifest(next);
      setDriveState(prev => prev ? { ...prev, ...result } : prev);
      if (progressLabel) setUploads(prev => { const copy = { ...prev }; delete copy[progressLabel]; return copy; });
      return true;
    } catch (error) {
      if (error instanceof ApiError && error.code === 'CONFLICT') {
        await loadWorkspace(accountId, masterKey);
        notify('error', 'Manifest changed elsewhere; reloaded the latest version. Please retry.');
      } else {
        notify('error', error instanceof Error ? error.message : 'Unable to save manifest');
      }
      return false;
    }
  }, [accountId, driveState, masterKey, loadWorkspace, notify]);

  async function uploadFiles(files: FileList | File[], targetFileId?: string) {
    if (!accountId || !masterKey || !manifest || !driveState) return;
    setBusy(true);
    // Batch uploads must advance the manifest and CAS version locally between
    // files; React state from this render is stale for subsequent iterations.
    let workingManifest = manifest;
    let workingVersion = driveState.manifestVersion;
    let availableBytes = driveState.availableBytes;
    const commitNext = async (next: Manifest, progressName: string): Promise<DriveState | null> => {
      const label = `Saving ${progressName}`;
      const envelope = await seal(
        new TextEncoder().encode(JSON.stringify(next)), masterKey,
        { accountId, objectId: driveState.manifestObjectId }
      );
      try {
        const state = await api.putManifest(envelope, workingVersion, percent =>
          setUploads(prev => ({ ...prev, [label]: { name: progressName, percent } })));
        workingManifest = next;
        workingVersion = state.manifestVersion;
        availableBytes = state.availableBytes;
        setManifest(next);
        setDriveState(state);
        setUploads(prev => { const copy = { ...prev }; delete copy[label]; return copy; });
        return state;
      } catch (error) {
        setUploads(prev => { const copy = { ...prev }; delete copy[label]; return copy; });
        if (error instanceof ApiError && error.code === 'CONFLICT') {
          const fresh = await loadWorkspace(accountId, masterKey);
          workingManifest = fresh.manifest;
          workingVersion = fresh.state.manifestVersion;
          availableBytes = fresh.state.availableBytes;
          notify('error', 'Manifest changed elsewhere; reloaded the latest version. Please retry.');
        } else {
          notify('error', error instanceof Error ? error.message : 'Unable to save manifest');
        }
        return null;
      }
    };
    try {
      for (const file of Array.from(files)) {
        if (file.size + 32 > availableBytes) {
          notify('error', `Not enough quota for ${file.name}`);
          continue;
        }
        const plaintext = new Uint8Array(await file.arrayBuffer());
        const objectId = randomHex(16);
        const scope: AadScope = { accountId, objectId };
        const envelope = await seal(plaintext, masterKey, scope);
        const label = `Encrypting & uploading ${file.name}`;
        setUploads(prev => ({ ...prev, [label]: { name: file.name, percent: 0 } }));
        let uploaded = false;
        try {
          await api.putObject(objectId, envelope, percent =>
            setUploads(prev => ({ ...prev, [label]: { name: file.name, percent } })));
          uploaded = true;
        } finally {
          setUploads(prev => { const copy = { ...prev }; delete copy[label]; return copy; });
        }
        const now = Date.now();
        let next: Manifest;
        if (targetFileId) {
          next = addFileVersion(workingManifest, {
            fileId: targetFileId, versionId: randomHex(16), objectId, bytes: envelope.length, now,
          });
        } else {
          const fileId = randomHex(16);
          next = createFile(workingManifest, {
            fileId, folderId: view === 'files' ? folderId : null,
            nameEnvelope: await encryptName(file.name, masterKey, accountId, fileId),
            mimeEnvelope: await encryptMime(file.type || 'application/octet-stream', masterKey, accountId, fileId),
            versionId: randomHex(16), objectId, bytes: envelope.length, now,
          });
        }
        const saved = await commitNext(next, `Saving ${file.name}`);
        if (saved) {
          notify('success', targetFileId ? `New version uploaded for ${file.name}` : `Uploaded ${file.name}`);
        } else if (uploaded) {
          // Avoid leaving orphaned ciphertext when the manifest commit fails.
          await api.deleteObject(objectId).catch(() => { /* best-effort */ });
          const state = await api.state().catch(() => null);
          if (state) { availableBytes = state.availableBytes; setDriveState(state); }
        }
      }
      const state = await api.state();
      setDriveState(state);
    } catch (error) {
      notify('error', error instanceof Error ? error.message : 'Upload failed');
    } finally {
      setBusy(false);
      if (fileInput.current) fileInput.current.value = '';
    }
  }

  async function handleNewFolder() {
    if (!accountId || !masterKey || !manifest || !driveState) return;
    const name = window.prompt('Folder name');
    if (!name?.trim()) return;
    const folderNodeId = randomHex(16);
    const next = createFolder(manifest, {
      folderId: folderNodeId, parentId: folderId,
      nameEnvelope: await encryptName(name.trim(), masterKey, accountId, folderNodeId),
      now: Date.now(),
    });
    if (await commitManifest(next)) notify('success', 'Folder created');
  }

  async function handleRename(nodeKind: 'folder' | 'file', nodeId: string, current: string) {
    if (!accountId || !masterKey || !manifest) return;
    const name = window.prompt('New name', current);
    if (!name?.trim() || name.trim() === current) return;
    const next = cloneManifest(manifest);
    const encoded = await encryptName(name.trim(), masterKey, accountId, nodeId);
    if (nodeKind === 'folder') {
      const folder = next.folders.find(f => f.folderId === nodeId);
      if (folder) { folder.nameEnvelope = encoded; folder.updatedAt = Date.now(); }
    } else {
      const file = next.files.find(f => f.fileId === nodeId);
      if (file) { file.nameEnvelope = encoded; file.updatedAt = Date.now(); }
    }
    if (await commitManifest(next)) notify('success', 'Renamed');
  }

  async function handleDownload(file: DecodedFile, versionId?: string) {
    if (!accountId || !masterKey) return;
    const version = file.versions.find(v => v.versionId === versionId) ?? file.versions.at(-1);
    if (!version) return;
    try {
      const envelope = await api.object(version.objectId);
      if (!envelope) throw new Error('Encrypted object missing');
      const plain = await unseal(envelope, masterKey, { accountId, objectId: version.objectId });
      const blob = new Blob([plain as unknown as BlobPart], { type: file.mime || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = file.name;
      link.click();
      URL.revokeObjectURL(url);
      notify('success', `Downloaded ${file.name}`);
    } catch (error) {
      notify('error', error instanceof Error ? error.message : 'Download failed');
    }
  }

  async function purgeObjects(objectIds: string[]) {
    for (const objectId of objectIds) {
      try { await api.deleteObject(objectId); } catch { /* best-effort cleanup */ }
    }
  }

  const [decodedData, setDecodedData] = useState<{ folders: DecodedFolder[]; files: DecodedFile[] } | null>(null);
  useEffect(() => {
    let active = true;
    if (!manifest || !masterKey || !accountId) {
      setDecodedData(null);
      return;
    }
    (async () => {
      const folders: DecodedFolder[] = [];
      const files: DecodedFile[] = [];
      for (const folder of manifest.folders) {
        folders.push({ ...folder, name: await decryptName(folder.nameEnvelope, masterKey, accountId, folder.folderId) });
      }
      for (const file of manifest.files) {
        const current = file.versions.find(v => v.versionId === file.currentVersionId) ?? file.versions.at(-1);
        files.push({
          ...file,
          name: await decryptName(file.nameEnvelope, masterKey, accountId, file.fileId),
          mime: await decryptMime(file.mimeEnvelope, masterKey, accountId, file.fileId),
          size: current?.bytes ?? 0,
        });
      }
      if (active) setDecodedData({ folders, files });
    })().catch(error => { if (active) notify('error', error instanceof Error ? error.message : 'Unable to decrypt manifest'); });
    return () => { active = false; };
  }, [manifest, masterKey, accountId, notify]);

  const selectedFile = useMemo(() =>
    decodedData?.files.find(f => f.fileId === selectedFileId) ?? null,
  [decodedData, selectedFileId]);

  const visibleFolders = useMemo(() => {
    if (!decodedData) return [];
    const q = search.trim().toLowerCase();
    return decodedData.folders.filter(f => {
      if (view === 'trash') return Boolean(f.trashedAt);
      if (view === 'favorites') return !f.trashedAt && f.favorite;
      return !f.trashedAt && f.parentId === folderId;
    }).filter(f => !q || f.name.toLowerCase().includes(q));
  }, [decodedData, view, folderId, search]);

  const visibleFiles = useMemo(() => {
    if (!decodedData) return [];
    const q = search.trim().toLowerCase();
    return decodedData.files.filter(f => {
      if (view === 'trash') return Boolean(f.trashedAt);
      if (view === 'favorites') return !f.trashedAt && f.favorite;
      return !f.trashedAt && f.folderId === folderId;
    }).filter(f => !q || f.name.toLowerCase().includes(q));
  }, [decodedData, view, folderId, search]);

  const breadcrumbs = useMemo(() => {
    const trail: Array<{ id: string; name: string }> = [];
    let current = folderId;
    while (current && decodedData) {
      const folder = decodedData.folders.find(f => f.folderId === current);
      if (!folder) break;
      trail.unshift({ id: folder.folderId, name: folder.name });
      current = folder.parentId;
    }
    return trail;
  }, [folderId, decodedData]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4500);
    return () => window.clearTimeout(timer);
  }, [toast]);

  async function handleLock() {
    if (accountId) sessionStorage.removeItem(cacheKey(accountId));
    setMasterKey(null);
    setManifest(null);
    setDecodedData(null);
    setRecoveryKeyOnce('');
    setUnlockSecret('');
    setPhase('unlock');
  }

  async function handleLogout() {
    try { await api.logout(); } catch { /* session may already be revoked */ }
    if (accountId) sessionStorage.removeItem(cacheKey(accountId));
    setMasterKey(null);
    setManifest(null);
    setDecodedData(null);
    setAccountId('');
    setPhase('auth');
  }

  return (
    <div className="app-shell">
      {toast && <div className={`toast toast-${toast.kind}`} role="status">{toast.text}</div>}

      {phase === 'loading' && <div className="center-screen"><div className="spinner" /><p>Connecting to K·VAULT</p></div>}

      {phase === 'auth' && (
        <div className="auth-screen">
          <div className="auth-card">
            <div className="brand-mark">K<span>·</span>VAULT</div>
            <h1>Your encrypted Drive</h1>
            <p className="muted">Zero-knowledge file storage. Keys stay in your browser; administrators never see your names or plaintext.</p>
            <div className="tabs">
              <button className={authMode === 'login' ? 'active' : ''} onClick={() => setAuthMode('login')}>Sign in</button>
              <button className={authMode === 'register' ? 'active' : ''} onClick={() => setAuthMode('register')}>Create account</button>
            </div>
            <form onSubmit={handleAuth}>
              <label>Email<input type="email" required value={email} onChange={e => setEmail(e.target.value)} autoComplete="email" /></label>
              <label>Password<input type="password" required minLength={12} value={password} onChange={e => setPassword(e.target.value)} autoComplete={authMode === 'login' ? 'current-password' : 'new-password'} /></label>
              <button className="primary full" disabled={busy}>{busy ? 'Please wait…' : authMode === 'login' ? 'Sign in' : 'Create & verify account'}</button>
            </form>
            <p className="dev-note">Development build: email verification codes are read from the local development outbox.</p>
          </div>
        </div>
      )}

      {phase === 'setup' && (
        <div className="auth-screen">
          <div className="auth-card wide">
            <div className="brand-mark">K<span>·</span>VAULT</div>
            <h1>Create your vault keys</h1>
            <p className="muted">Your master key is generated locally and wrapped by keys you control. Neither your password nor your keys are sent to the server.</p>
            <form onSubmit={handleSetup}>
              <label>Vault passphrase (at least 14 characters)
                <input type="password" required minLength={14} value={passphrase} onChange={e => setPassphrase(e.target.value)} autoComplete="new-password" />
              </label>
              <button className="primary full" disabled={busy}>{busy ? 'Generating keys…' : 'Generate keys & initialize Drive'}</button>
            </form>
          </div>
        </div>
      )}

      {phase === 'unlock' && (
        <div className="auth-screen">
          <div className="auth-card">
            <div className="brand-mark">K<span>·</span>VAULT</div>
            <h1>Unlock your vault</h1>
            <p className="muted">Enter your recovery key or vault passphrase to unwrap the master key locally.</p>
            <form onSubmit={handleUnlock}>
              <label>Recovery key or passphrase
                <input type="password" required value={unlockSecret} onChange={e => setUnlockSecret(e.target.value)} autoComplete="off" />
              </label>
              <button className="primary full" disabled={busy}>{busy ? 'Unwrapping…' : 'Unlock'}</button>
            </form>
          </div>
        </div>
      )}

      {phase === 'drive' && driveState && (
        <div className="workspace">
          <aside className="sidebar">
            <div className="brand-mark small">K<span>·</span>VAULT</div>
            <div className="sidebar-section">
              <button className={`nav-item ${view === 'files' && !folderId ? 'active' : ''}`} onClick={() => { setView('files'); setFolderId(null); }}>🏠 My Drive</button>
              <button className={`nav-item ${view === 'favorites' ? 'active' : ''}`} onClick={() => { setView('favorites'); setFolderId(null); }}>★ Favorites</button>
              <button className={`nav-item ${view === 'trash' ? 'active' : ''}`} onClick={() => { setView('trash'); setFolderId(null); }}>🗑 Trash</button>
            </div>
            <div className="quota-card">
              <div className="quota-title">Encrypted storage</div>
              <div className="quota-bar"><div style={{ width: `${Math.min(100, Math.round((driveState.usageBytes / Math.max(1, driveState.quotaBytes)) * 100))}%` }} /></div>
              <div className="quota-meta">{formatBytes(driveState.usageBytes)} of {formatBytes(driveState.quotaBytes)}</div>
            </div>
            <div className="sidebar-footer">
              <button className="nav-item" onClick={handleLock}>🔒 Lock vault</button>
              <button className="nav-item" onClick={handleLogout}>↩ Sign out</button>
            </div>
          </aside>

          <main className="main-panel">
            <header className="topbar">
              <div>
                <div className="breadcrumbs">
                  <button onClick={() => { setView('files'); setFolderId(null); }}>My Drive</button>
                  {view !== 'files' && <span> / {view === 'favorites' ? 'Favorites' : 'Trash'}</span>}
                  {view === 'files' && breadcrumbs.map(b => <span key={b.id}> / <button onClick={() => setFolderId(b.id)}>{b.name}</button></span>)}
                </div>
                <h2>{view === 'files' ? breadcrumbs.at(-1)?.name ?? 'My Drive' : view === 'favorites' ? 'Favorites' : 'Trash'}</h2>
              </div>
              <div className="topbar-actions">
                <input className="search" type="search" placeholder="Search encrypted names…" value={search} onChange={e => setSearch(e.target.value)} />
                <div className="segmented">
                  <button className={layout === 'grid' ? 'active' : ''} onClick={() => setLayout('grid')} title="Grid view">▦</button>
                  <button className={layout === 'list' ? 'active' : ''} onClick={() => setLayout('list')} title="List view">☰</button>
                </div>
              </div>
            </header>

            {Object.values(uploads).length > 0 && (
              <div className="upload-strip">
                {Object.entries(uploads).map(([key, item]) => (
                  <div key={key} className="upload-row"><span>{item.name}</span><div className="quota-bar"><div style={{ width: `${item.percent}%` }} /></div><span>{item.percent}%</span></div>
                ))}
              </div>
            )}

            <div className="action-bar">
              {view === 'trash' ? (
                <button className="danger" disabled={busy} onClick={async () => {
                  if (!manifest || !window.confirm('Permanently delete everything in Trash?')) return;
                  const result = purgeTrash(manifest);
                  if (await commitManifest(result.manifest)) await purgeObjects(result.purgedObjectIds);
                }}>Empty trash</button>
              ) : (
                <>
                  <label className="button primary file-picker">
                    + Upload files
                    <input ref={fileInput} type="file" multiple hidden onChange={e => e.target.files && uploadFiles(e.target.files)} />
                  </label>
                  <button disabled={busy} onClick={handleNewFolder}>+ New folder</button>
                </>
              )}
              {keySlots.length > 0 && <span className="muted small">🔑 {keySlots.length} recovery slot{keySlots.length === 1 ? '' : 's'}</span>}
            </div>

            <div className={`nodes ${layout}`}>
              {visibleFolders.map(folder => (
                <div key={folder.folderId} className={`node-card ${layout}`} onDoubleClick={() => { setView('files'); setFolderId(folder.folderId); }}>
                  <div className="node-icon">📁</div>
                  <div className="node-body">
                    <button className="node-title" onClick={() => { setView('files'); setFolderId(folder.folderId); }}>{folder.name}</button>
                    <div className="node-meta">Folder · {formatDate(folder.updatedAt)}</div>
                  </div>
                  <div className="node-actions">
                    {view === 'trash' ? (
                      <button title="Restore" disabled={busy} onClick={async () => {
                        if (!manifest) return;
                        if (await commitManifest(restoreNode(manifest, 'folder', folder.folderId, Date.now()))) notify('success', 'Restored');
                      }}>♻</button>
                    ) : (
                      <>
                        <button title="Favorite" onClick={async () => { if (manifest && await commitManifest(setFavorite(manifest, 'folder', folder.folderId, !folder.favorite))) return; }}>{folder.favorite ? '★' : '☆'}</button>
                        <button title="Rename" onClick={() => handleRename('folder', folder.folderId, folder.name)}>✎</button>
                        <button title="Move to trash" disabled={busy} onClick={async () => { if (manifest && await commitManifest(trashNode(manifest, 'folder', folder.folderId, Date.now()))) notify('info', 'Moved to trash'); }}>🗑</button>
                      </>
                    )}
                  </div>
                </div>
              ))}
              {visibleFiles.map(file => (
                <div key={file.fileId} className={`node-card ${layout}`} onDoubleClick={() => handleDownload(file)}>
                  <div className="node-icon">📄</div>
                  <div className="node-body">
                    <button className="node-title" onClick={() => setSelectedFileId(file.fileId)}>{file.name}</button>
                    <div className="node-meta">{formatBytes(file.size)} · {file.versions.length} version{file.versions.length === 1 ? '' : 's'} · {formatDate(file.updatedAt)}</div>
                  </div>
                  <div className="node-actions">
                    {view === 'trash' ? (
                      <button title="Restore" disabled={busy} onClick={async () => {
                        if (!manifest) return;
                        if (await commitManifest(restoreNode(manifest, 'file', file.fileId, Date.now()))) notify('success', 'Restored');
                      }}>♻</button>
                    ) : (
                      <>
                        <button title="Download" onClick={() => handleDownload(file)}>⬇</button>
                        <button title="Favorite" onClick={async () => { if (manifest) await commitManifest(setFavorite(manifest, 'file', file.fileId, !file.favorite)); }}>{file.favorite ? '★' : '☆'}</button>
                        <button title="Rename" onClick={() => handleRename('file', file.fileId, file.name)}>✎</button>
                        <button title="Move to trash" disabled={busy} onClick={async () => { if (manifest && await commitManifest(trashNode(manifest, 'file', file.fileId, Date.now()))) notify('info', 'Moved to trash'); }}>🗑</button>
                      </>
                    )}
                  </div>
                </div>
              ))}
              {visibleFolders.length === 0 && visibleFiles.length === 0 && (
                <div className="empty-state">Nothing here yet. Upload a file or create a folder — everything is encrypted before it leaves your browser.</div>
              )}
            </div>
          </main>

          {selectedFile && (
            <aside className="detail-panel">
              <div className="detail-head"><h3>{selectedFile.name}</h3><button onClick={() => setSelectedFileId(null)}>✕</button></div>
              <p className="muted small">{selectedFile.mime} · {formatBytes(selectedFile.size)}</p>
              <button className="primary full" onClick={() => handleDownload(selectedFile)}>⬇ Download current version</button>
              <label className="button full file-picker">
                + Upload new version
                <input type="file" hidden onChange={e => e.target.files && uploadFiles(e.target.files, selectedFile.fileId)} />
              </label>
              <h4>Version history</h4>
              <ul className="versions">
                {[...selectedFile.versions].reverse().map((version, index) => (
                  <li key={version.versionId}>
                    <div><strong>v{selectedFile.versions.length - index}</strong> · {formatBytes(version.bytes)} · {formatDate(version.createdAt)}</div>
                    <div className="version-actions">
                      <button onClick={() => handleDownload(selectedFile, version.versionId)}>Download</button>
                      {selectedFile.versions.length > 1 && <button disabled={busy} onClick={async () => {
                        if (!manifest) return;
                        const result = deleteFileVersion(manifest, selectedFile.fileId, version.versionId);
                        if (await commitManifest(result.manifest)) await purgeObjects(result.purgedObjectIds);
                      }}>Delete</button>}
                    </div>
                  </li>
                ))}
              </ul>
            </aside>
          )}
        </div>
      )}

      {recoveryKeyOnce && phase === 'drive' && (
        <div className="modal-backdrop">
          <div className="modal">
            <h3>Save your recovery key</h3>
            <p className="muted">This key can restore your vault if you lose your passphrase. It will not be shown again and is never sent to the server.</p>
            <code className="recovery-code">{recoveryKeyOnce}</code>
            <div className="modal-actions">
              <button onClick={() => navigator.clipboard?.writeText(recoveryKeyOnce)}>Copy</button>
              <button className="primary" onClick={() => setRecoveryKeyOnce('')}>I saved it</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
