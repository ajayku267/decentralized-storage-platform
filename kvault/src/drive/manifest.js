import { newId, validateId } from '../identity.js';

// Plaintext Drive manifest model. It exists ONLY on the client: before upload
// it is encrypted with the user's master key and sent as an opaque KV01
// envelope. Folder/file names, MIME types, favorite flags, trash state and
// version history are never visible to the server or to administrators.
const MAX_NODES = 20_000;
const MAX_VERSIONS = 100;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

export function emptyManifest() {
  return { v: 1, folders: [], files: [] };
}

function checkEnvelopeField(value, label) {
  if (typeof value !== 'string' || value.length > 2048 || !BASE64.test(value)) {
    throw new TypeError('Invalid encrypted ' + label);
  }
}

export function validateManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) || manifest.v !== 1) {
    throw new TypeError('Invalid Drive manifest version');
  }
  if (!Array.isArray(manifest.folders) || !Array.isArray(manifest.files)) {
    throw new TypeError('Invalid Drive manifest structure');
  }
  if (manifest.folders.length + manifest.files.length > MAX_NODES) throw new RangeError('Manifest node limit exceeded');
  const folderIds = new Set();
  for (const folder of manifest.folders) {
    if (!folder || !/^[a-f0-9]{32}$/.test(folder.folderId) || folderIds.has(folder.folderId)) {
      throw new TypeError('Invalid folder ID');
    }
    folderIds.add(folder.folderId);
    if (folder.parentId !== null && !folderIds.has(folder.parentId) && !/^[a-f0-9]{32}$/.test(folder.parentId)) {
      throw new TypeError('Invalid parent folder');
    }
    checkEnvelopeField(folder.nameEnvelope, 'folder name');
  }
  const fileIds = new Set();
  for (const file of manifest.files) {
    if (!file || !/^[a-f0-9]{32}$/.test(file.fileId) || fileIds.has(file.fileId)) throw new TypeError('Invalid file ID');
    fileIds.add(file.fileId);
    if (file.folderId !== null && !folderIds.has(file.folderId)) throw new TypeError('Invalid file parent');
    checkEnvelopeField(file.nameEnvelope, 'file name');
    checkEnvelopeField(file.mimeEnvelope, 'file MIME type');
    if (!Array.isArray(file.versions) || file.versions.length < 1 || file.versions.length > MAX_VERSIONS) {
      throw new TypeError('Invalid file versions');
    }
    for (const version of file.versions) {
      validateId(version.objectId);
      validateId(version.versionId);
      if (!Number.isSafeInteger(version.bytes) || version.bytes < 32) throw new TypeError('Invalid version size');
    }
    if (!file.versions.some(v => v.versionId === file.currentVersionId)) {
      throw new TypeError('Current version not present');
    }
  }
  return manifest;
}

function clone(manifest) {
  return validateManifest(structuredClone(manifest));
}

export function findFolder(manifest, folderId) {
  if (folderId === null) return null;
  return manifest.folders.find(f => f.folderId === folderId) ?? null;
}

export function createFolder(manifest, { parentId = null, nameEnvelope, now = Date.now, folderId = newId() } = {}) {
  const next = clone(manifest);
  const time = now();
  checkEnvelopeField(nameEnvelope, 'folder name');
  if (parentId !== null) {
    const parent = findFolder(next, parentId);
    if (!parent || parent.trashedAt) throw new Error('Parent folder unavailable');
  }
  if (next.folders.length + next.files.length >= MAX_NODES) throw new RangeError('Node limit reached');
  next.folders.push({
    folderId, parentId, nameEnvelope, favorite: false, trashedAt: null,
    createdAt: time, updatedAt: time,
  });
  return next;
}

export function createFile(manifest, {
  folderId = null, nameEnvelope, mimeEnvelope, versionId = newId(), objectId, bytes, now = Date.now, fileId = newId(),
} = {}) {
  const next = clone(manifest);
  const time = now();
  checkEnvelopeField(nameEnvelope, 'file name');
  checkEnvelopeField(mimeEnvelope, 'file MIME type');
  validateId(objectId);
  validateId(versionId);
  if (folderId !== null) {
    const parent = findFolder(next, folderId);
    if (!parent || parent.trashedAt) throw new Error('Parent folder unavailable');
  }
  if (next.folders.length + next.files.length >= MAX_NODES) throw new RangeError('Node limit reached');
  next.files.push({
    fileId, folderId, nameEnvelope, mimeEnvelope, favorite: false, trashedAt: null,
    currentVersionId: versionId,
    versions: [{ versionId, objectId, bytes, createdAt: time }],
    createdAt: time, updatedAt: time,
  });
  return next;
}

export function addFileVersion(manifest, { fileId, versionId = newId(), objectId, bytes, now = Date.now } = {}) {
  const next = clone(manifest);
  const time = now();
  validateId(versionId);
  validateId(objectId);
  const file = next.files.find(f => f.fileId === fileId);
  if (!file || file.trashedAt) throw new Error('File unavailable');
  if (file.versions.length >= MAX_VERSIONS) throw new RangeError('Version limit reached');
  file.versions.push({ versionId, objectId, bytes, createdAt: time });
  file.currentVersionId = versionId;
  file.updatedAt = time;
  return next;
}

export function setFavorite(manifest, { nodeKind, nodeId, favorite, now = Date.now } = {}) {
  const next = clone(manifest);
  const time = now();
  const node = nodeKind === 'folder'
    ? next.folders.find(f => f.folderId === nodeId)
    : next.files.find(f => f.fileId === nodeId);
  if (!node || node.trashedAt) throw new Error('Node unavailable');
  node.favorite = favorite === true;
  node.updatedAt = time;
  return next;
}

function descendantFolderIds(manifest, rootId) {
  const result = new Set([rootId]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const folder of manifest.folders) {
      if (folder.parentId !== null && result.has(folder.parentId) && !result.has(folder.folderId)) {
        result.add(folder.folderId);
        changed = true;
      }
    }
  }
  return result;
}

export function trashNode(manifest, { nodeKind, nodeId, now = Date.now } = {}) {
  const next = clone(manifest);
  const time = now();
  if (nodeKind === 'folder') {
    if (!next.folders.some(f => f.folderId === nodeId)) throw new Error('Folder not found');
    const folders = descendantFolderIds(next, nodeId);
    for (const folder of next.folders) {
      if (folders.has(folder.folderId)) { folder.trashedAt = time; folder.updatedAt = time; }
    }
    for (const file of next.files) {
      if (file.folderId !== null && folders.has(file.folderId)) { file.trashedAt = time; file.updatedAt = time; }
    }
  } else {
    const file = next.files.find(f => f.fileId === nodeId);
    if (!file) throw new Error('File not found');
    file.trashedAt = time;
    file.updatedAt = time;
  }
  return next;
}

export function restoreNode(manifest, { nodeKind, nodeId, now = Date.now } = {}) {
  const next = clone(manifest);
  const time = now();
  if (nodeKind === 'folder') {
    if (!next.folders.some(f => f.folderId === nodeId)) throw new Error('Folder not found');
    const folders = descendantFolderIds(next, nodeId);
    const root = next.folders.find(f => f.folderId === nodeId);
    if (root.parentId !== null) {
      const parent = next.folders.find(f => f.folderId === root.parentId);
      if (parent?.trashedAt) throw new Error('Parent folder is in trash');
    }
    for (const folder of next.folders) {
      if (folders.has(folder.folderId)) { folder.trashedAt = null; folder.updatedAt = time; }
    }
    for (const file of next.files) {
      if (file.folderId !== null && folders.has(file.folderId)) { file.trashedAt = null; file.updatedAt = time; }
    }
  } else {
    const file = next.files.find(f => f.fileId === nodeId);
    if (!file) throw new Error('File not found');
    if (file.folderId !== null) {
      const parent = next.folders.find(f => f.folderId === file.folderId);
      if (parent?.trashedAt) throw new Error('Parent folder is in trash');
    }
    file.trashedAt = null;
    file.updatedAt = time;
  }
  return next;
}

export function deleteNodePermanently(manifest, { nodeKind, nodeId } = {}) {
  const next = clone(manifest);
  const purgedObjectIds = [];
  if (nodeKind === 'folder') {
    const folders = descendantFolderIds(next, nodeId);
    for (const file of next.files) {
      if (file.folderId !== null && folders.has(file.folderId)) {
        purgedObjectIds.push(...file.versions.map(v => v.objectId));
      }
    }
    next.files = next.files.filter(f => f.folderId === null || !folders.has(f.folderId));
    next.folders = next.folders.filter(f => !folders.has(f.folderId));
  } else {
    const file = next.files.find(f => f.fileId === nodeId);
    if (!file) throw new Error('File not found');
    purgedObjectIds.push(...file.versions.map(v => v.objectId));
    next.files = next.files.filter(f => f.fileId !== nodeId);
  }
  return { manifest: next, purgedObjectIds };
}

export function deleteFileVersion(manifest, { fileId, versionId } = {}) {
  const next = clone(manifest);
  const file = next.files.find(f => f.fileId === fileId);
  if (!file) throw new Error('File not found');
  if (file.versions.length <= 1) throw new Error('Cannot delete the only version');
  const version = file.versions.find(v => v.versionId === versionId);
  if (!version) throw new Error('Version not found');
  file.versions = file.versions.filter(v => v.versionId !== versionId);
  if (file.currentVersionId === versionId) {
    file.currentVersionId = file.versions.at(-1).versionId;
  }
  file.updatedAt = Date.now();
  return { manifest: next, purgedObjectIds: [version.objectId] };
}

export function purgeTrash(manifest) {
  const next = clone(manifest);
  const purgedObjectIds = [];
  for (const file of next.files) {
    if (file.trashedAt) purgedObjectIds.push(...file.versions.map(v => v.objectId));
  }
  next.files = next.files.filter(f => !f.trashedAt);
  next.folders = next.folders.filter(f => !f.trashedAt);
  return { manifest: next, purgedObjectIds };
}

export function listEntries(manifest, { folderId = null, view = 'files' } = {}) {
  validateManifest(manifest);
  const folders = view === 'files' || view === 'folders'
    ? manifest.folders.filter(f => !f.trashedAt && f.parentId === folderId)
    : [];
  const files = manifest.files.filter(f => {
    if (view === 'trash') return Boolean(f.trashedAt);
    if (view === 'favorites') return !f.trashedAt && f.favorite;
    return !f.trashedAt && f.folderId === folderId;
  });
  const trashedFolders = view === 'trash' ? manifest.folders.filter(f => f.trashedAt) : [];
  return { folders, files, trashedFolders };
}
