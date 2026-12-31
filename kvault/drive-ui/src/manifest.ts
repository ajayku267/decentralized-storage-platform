import { decryptField, encryptField, type AadScope } from './crypto';

export type FileVersion = { versionId: string; objectId: string; bytes: number; createdAt: number };
export type FolderNode = {
  folderId: string; parentId: string | null; nameEnvelope: string;
  favorite: boolean; trashedAt: number | null; createdAt: number; updatedAt: number;
};
export type FileNode = {
  fileId: string; folderId: string | null; nameEnvelope: string; mimeEnvelope: string;
  favorite: boolean; trashedAt: number | null; currentVersionId: string;
  versions: FileVersion[]; createdAt: number; updatedAt: number;
};
export type Manifest = { v: 1; folders: FolderNode[]; files: FileNode[] };

export function emptyManifest(): Manifest {
  return { v: 1, folders: [], files: [] };
}

export function cloneManifest(manifest: Manifest): Manifest {
  return {
    v: 1,
    folders: manifest.folders.map(f => ({ ...f })),
    files: manifest.files.map(f => ({ ...f, versions: f.versions.map(v => ({ ...v })) })),
  };
}

function nodeScope(accountId: string, objectId: string): AadScope {
  return { accountId, objectId };
}

export function encryptName(value: string, key: CryptoKey, accountId: string, objectId: string): Promise<string> {
  return encryptField(value.slice(0, 256), key, nodeScope(accountId, objectId), 'name');
}

export function decryptName(encoded: string, key: CryptoKey, accountId: string, objectId: string): Promise<string> {
  return decryptField(encoded, key, nodeScope(accountId, objectId), 'name');
}

export function encryptMime(value: string, key: CryptoKey, accountId: string, objectId: string): Promise<string> {
  return encryptField(value.slice(0, 128), key, nodeScope(accountId, objectId), 'mime');
}

export function decryptMime(encoded: string, key: CryptoKey, accountId: string, objectId: string): Promise<string> {
  return decryptField(encoded, key, nodeScope(accountId, objectId), 'mime');
}

export function createFolder(manifest: Manifest, input: {
  folderId: string; parentId: string | null; nameEnvelope: string; now: number;
}): Manifest {
  const next = cloneManifest(manifest);
  if (input.parentId !== null) {
    const parent = next.folders.find(f => f.folderId === input.parentId);
    if (!parent || parent.trashedAt) throw new Error('Parent folder unavailable');
  }
  next.folders.push({
    folderId: input.folderId, parentId: input.parentId, nameEnvelope: input.nameEnvelope,
    favorite: false, trashedAt: null, createdAt: input.now, updatedAt: input.now,
  });
  return next;
}

export function createFile(manifest: Manifest, input: {
  fileId: string; folderId: string | null; nameEnvelope: string; mimeEnvelope: string;
  versionId: string; objectId: string; bytes: number; now: number;
}): Manifest {
  const next = cloneManifest(manifest);
  if (input.folderId !== null) {
    const parent = next.folders.find(f => f.folderId === input.folderId);
    if (!parent || parent.trashedAt) throw new Error('Parent folder unavailable');
  }
  next.files.push({
    fileId: input.fileId, folderId: input.folderId, nameEnvelope: input.nameEnvelope,
    mimeEnvelope: input.mimeEnvelope, favorite: false, trashedAt: null,
    currentVersionId: input.versionId,
    versions: [{ versionId: input.versionId, objectId: input.objectId, bytes: input.bytes, createdAt: input.now }],
    createdAt: input.now, updatedAt: input.now,
  });
  return next;
}

export function addFileVersion(manifest: Manifest, input: {
  fileId: string; versionId: string; objectId: string; bytes: number; now: number;
}): Manifest {
  const next = cloneManifest(manifest);
  const file = next.files.find(f => f.fileId === input.fileId);
  if (!file || file.trashedAt) throw new Error('File unavailable');
  file.versions.push({ versionId: input.versionId, objectId: input.objectId, bytes: input.bytes, createdAt: input.now });
  file.currentVersionId = input.versionId;
  file.updatedAt = input.now;
  return next;
}

export function deleteFileVersion(manifest: Manifest, fileId: string, versionId: string): {
  manifest: Manifest; purgedObjectIds: string[];
} {
  const next = cloneManifest(manifest);
  const file = next.files.find(f => f.fileId === fileId);
  if (!file) throw new Error('File not found');
  if (file.versions.length <= 1) throw new Error('Cannot delete the only version');
  const version = file.versions.find(v => v.versionId === versionId);
  if (!version) throw new Error('Version not found');
  file.versions = file.versions.filter(v => v.versionId !== versionId);
  if (file.currentVersionId === versionId) file.currentVersionId = file.versions.at(-1)!.versionId;
  return { manifest: next, purgedObjectIds: [version.objectId] };
}

export function setFavorite(manifest: Manifest, nodeKind: 'folder' | 'file', nodeId: string, favorite: boolean): Manifest {
  const next = cloneManifest(manifest);
  const node = nodeKind === 'folder'
    ? next.folders.find(f => f.folderId === nodeId)
    : next.files.find(f => f.fileId === nodeId);
  if (!node || node.trashedAt) throw new Error('Node unavailable');
  node.favorite = favorite;
  return next;
}

function descendantFolderIds(manifest: Manifest, rootId: string): Set<string> {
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

export function trashNode(manifest: Manifest, nodeKind: 'folder' | 'file', nodeId: string, now: number): Manifest {
  const next = cloneManifest(manifest);
  if (nodeKind === 'folder') {
    const folders = descendantFolderIds(next, nodeId);
    for (const folder of next.folders) {
      if (folders.has(folder.folderId)) { folder.trashedAt = now; folder.updatedAt = now; }
    }
    for (const file of next.files) {
      if (file.folderId !== null && folders.has(file.folderId)) { file.trashedAt = now; file.updatedAt = now; }
    }
  } else {
    const file = next.files.find(f => f.fileId === nodeId);
    if (!file) throw new Error('File not found');
    file.trashedAt = now;
    file.updatedAt = now;
  }
  return next;
}

export function restoreNode(manifest: Manifest, nodeKind: 'folder' | 'file', nodeId: string, now: number): Manifest {
  const next = cloneManifest(manifest);
  if (nodeKind === 'folder') {
    const root = next.folders.find(f => f.folderId === nodeId);
    if (!root) throw new Error('Folder not found');
    if (root.parentId !== null) {
      const parent = next.folders.find(f => f.folderId === root.parentId);
      if (parent?.trashedAt) throw new Error('Parent folder is in trash');
    }
    const folders = descendantFolderIds(next, nodeId);
    for (const folder of next.folders) {
      if (folders.has(folder.folderId)) { folder.trashedAt = null; folder.updatedAt = now; }
    }
    for (const file of next.files) {
      if (file.folderId !== null && folders.has(file.folderId)) { file.trashedAt = null; file.updatedAt = now; }
    }
  } else {
    const file = next.files.find(f => f.fileId === nodeId);
    if (!file) throw new Error('File not found');
    if (file.folderId !== null) {
      const parent = next.folders.find(f => f.folderId === file.folderId);
      if (parent?.trashedAt) throw new Error('Parent folder is in trash');
    }
    file.trashedAt = null;
    file.updatedAt = now;
  }
  return next;
}

export function purgeTrash(manifest: Manifest): { manifest: Manifest; purgedObjectIds: string[] } {
  const next = cloneManifest(manifest);
  const purgedObjectIds: string[] = [];
  for (const file of next.files) if (file.trashedAt) purgedObjectIds.push(...file.versions.map(v => v.objectId));
  next.files = next.files.filter(f => !f.trashedAt);
  next.folders = next.folders.filter(f => !f.trashedAt);
  return { manifest: next, purgedObjectIds };
}
