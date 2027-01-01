import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createKinetikId, totpCode } from '../src/kinetik-id/index.js';
import {
  generateMasterKey, generateRecoveryKey, deriveKekFromRecoveryKey, deriveKekFromPassphrase,
  wrapMasterKey, unwrapMasterKey, encryptNodeField, decryptNodeField,
  encryptManifest, decryptManifest, webcryptoSeal, webcryptoUnseal, webcryptoImportKey,
  emptyManifest, createFolder, createFile, addFileVersion, setFavorite,
  trashNode, restoreNode, deleteNodePermanently, deleteFileVersion, purgeTrash,
  listEntries, validateManifest, manifestObjectId,
} from '../src/drive/index.js';
import { newId } from '../src/identity.js';
import { seal, unseal } from '../src/envelope.js';

const PASSWORD = 'correct-horse-battery-staple-42!';

async function fixture(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'kvault-drive-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const id = await createKinetikId({
    dataDir: join(root, 'state'),
    objectRoot: join(root, 'objects'),
    ...options,
  });
  async function user(email) {
    const { accountId, verificationChallengeId } = await id.accounts.register({ email, password: PASSWORD });
    const code = id.outbox.list({ destination: email }).at(-1).code;
    await id.accounts.verifyEmail({ challengeId: verificationChallengeId, code });
    const device = await id.devices.register(accountId, { label: 'drive-device' });
    const session = await id.userSessions.issue(accountId, { deviceId: device.deviceId, realm: 'user' });
    return { accountId, device, session, ctx: await id.gateway.authenticate(session.token) };
  }
  return { root, id, user };
}

test('WebCrypto browser envelope format interoperates with Node seal/unseal', async () => {
  const accountId = newId(), objectId = newId();
  const scope = { accountId, objectId };
  const masterKey = generateMasterKey();
  const webKey = await webcryptoImportKey(masterKey);
  const plaintext = Buffer.from('synthetic drive payload with unicode: \u2603');

  const nodeEnvelope = seal(plaintext, masterKey, scope);
  assert.deepEqual(await webcryptoUnseal(nodeEnvelope, webKey, scope), plaintext);
  const browserEnvelope = await webcryptoSeal(plaintext, webKey, scope);
  assert.deepEqual(unseal(browserEnvelope, masterKey, scope), plaintext);
  assert.throws(() => unseal(browserEnvelope, masterKey,
    { accountId, objectId: newId() }));
});

test('user-controlled master and recovery keys wrap without server knowledge', async () => {
  const accountId = newId(), slotId = newId();
  const masterKey = generateMasterKey();
  const recoveryKey = generateRecoveryKey();
  assert.equal(recoveryKey.length, 52); // 32 bytes base32
  const kek = deriveKekFromRecoveryKey(recoveryKey);
  const wrapped = wrapMasterKey(masterKey, kek, { accountId, slotId });
  assert.equal(wrapped.subarray(0, 4).toString('ascii'), 'KV01');
  assert.equal(wrapped.includes(masterKey), false);
  assert.deepEqual(unwrapMasterKey(wrapped, kek, { accountId, slotId }), masterKey);
  assert.throws(() => unwrapMasterKey(wrapped, kek, { accountId, slotId: newId() }));
  assert.throws(() => unwrapMasterKey(wrapped, deriveKekFromRecoveryKey(generateRecoveryKey()),
    { accountId, slotId }));

  const salt = Buffer.alloc(16, 0x42);
  const passKek = await deriveKekFromPassphrase('a-long-user-passphrase-2026', salt, 100_000);
  const wrappedByPassphrase = wrapMasterKey(masterKey, passKek, { accountId, slotId });
  assert.deepEqual(unwrapMasterKey(wrappedByPassphrase, passKek, { accountId, slotId }), masterKey);
  await assert.rejects(deriveKekFromPassphrase('short', salt, 100_000), RangeError);
});

test('encrypted manifest supports folders, versions, favorites, trash and restore', () => {
  const accountId = newId();
  const masterKey = generateMasterKey();
  const scope = { accountId, objectId: manifestObjectId(accountId) };
  const enc = (id, field, value) => encryptNodeField(value, masterKey, { accountId, objectId: id, field });
  const dec = (id, field, encoded) => decryptNodeField(encoded, masterKey, { accountId, objectId: id, field });

  const folderId = newId(), fileId = newId(), objectId1 = newId(), objectId2 = newId();
  let manifest = emptyManifest();
  manifest = createFolder(manifest, { folderId, nameEnvelope: enc(folderId, 'name', 'Projects') });
  manifest = createFile(manifest, {
    fileId, folderId, nameEnvelope: enc(fileId, 'name', 'roadmap.txt'),
    mimeEnvelope: enc(fileId, 'mime', 'text/plain'), objectId: objectId1, bytes: 120,
  });
  assert.equal(listEntries(manifest, { folderId }).files.length, 1);
  assert.equal(dec(fileId, 'name', manifest.files[0].nameEnvelope), 'roadmap.txt');
  assert.equal(dec(folderId, 'name', manifest.folders[0].nameEnvelope), 'Projects');
  assert.equal(manifest.includes?.('Projects'), undefined);
  assert.equal(JSON.stringify(manifest).includes('roadmap.txt'), false);

  manifest = addFileVersion(manifest, { fileId, objectId: objectId2, bytes: 140 });
  assert.equal(manifest.files[0].versions.length, 2);
  assert.equal(manifest.files[0].currentVersionId, manifest.files[0].versions[1].versionId);

  manifest = setFavorite(manifest, { nodeKind: 'file', nodeId: fileId, favorite: true });
  assert.equal(listEntries(manifest, { view: 'favorites' }).files.length, 1);

  manifest = trashNode(manifest, { nodeKind: 'folder', nodeId: folderId });
  assert.equal(listEntries(manifest, { view: 'files', folderId: null }).files.length, 0);
  assert.equal(listEntries(manifest, { view: 'trash' }).files.length, 1);
  manifest = restoreNode(manifest, { nodeKind: 'folder', nodeId: folderId });
  assert.equal(listEntries(manifest, { view: 'files', folderId }).files.length, 1);

  const envelope = encryptManifest(manifest, masterKey, scope);
  assert.equal(envelope.includes(Buffer.from('roadmap.txt')), false);
  const restored = decryptManifest(envelope, masterKey, scope);
  validateManifest(restored);
  assert.deepEqual(restored, manifest);
  assert.throws(() => decryptManifest(envelope, generateMasterKey(), scope));

  const purged = deleteFileVersion(manifest, { fileId, versionId: manifest.files[0].versions[0].versionId });
  assert.deepEqual(purged.purgedObjectIds, [objectId1]);
  assert.equal(purged.manifest.files[0].versions.length, 1);
  const removed = deleteNodePermanently(purged.manifest, { nodeKind: 'file', nodeId: fileId });
  assert.deepEqual(removed.purgedObjectIds, [objectId2]);
  assert.equal(removed.manifest.files.length, 0);
});

test('trash cascade and purge return every orphaned version object', () => {
  const folderId = newId(), childId = newId(), fileId = newId();
  let manifest = emptyManifest();
  const enc = (id, value) => Buffer.from(value).toString('base64');
  manifest = createFolder(manifest, { folderId, nameEnvelope: enc(folderId, 'root') });
  manifest = createFolder(manifest, { folderId: childId, parentId: folderId, nameEnvelope: enc(childId, 'child') });
  manifest = createFile(manifest, {
    fileId, folderId: childId, nameEnvelope: enc(fileId, 'f'),
    mimeEnvelope: enc(fileId, 'text/plain'), objectId: newId(), bytes: 64,
  });
  manifest = trashNode(manifest, { nodeKind: 'folder', nodeId: folderId });
  assert.equal(listEntries(manifest, { view: 'trash' }).trashedFolders.length, 2);
  assert.throws(() => restoreNode(manifest, { nodeKind: 'folder', nodeId: childId }), /Parent folder/);
  const purged = purgeTrash(manifest);
  assert.equal(purged.purgedObjectIds.length, 1);
  assert.equal(purged.manifest.folders.length, 0);
  assert.equal(purged.manifest.files.length, 0);
});

test('DriveService enforces session ownership, manifest CAS, versioning and quota', async t => {
  const { id, user } = await fixture(t, { quotaBytes: 4096 });
  const alice = await user('alice-drive@example.test');
  const bob = await user('bob-drive@example.test');
  const masterKey = generateMasterKey();
  const recoveryKey = generateRecoveryKey();
  const kek = deriveKekFromRecoveryKey(recoveryKey);
  const slotId = newId();
  const slotEnvelope = wrapMasterKey(masterKey, kek, { accountId: alice.accountId, slotId });

  const slot = await id.drive.createKeySlot(alice.ctx, slotEnvelope, { slotId });
  assert.equal(slot.slotId, slotId);
  assert.equal((await id.drive.listKeySlots(alice.ctx)).length, 1);
  assert.deepEqual(await id.drive.getKeySlot(alice.ctx, slot.slotId), slotEnvelope);
  await assert.rejects(id.drive.getKeySlot(bob.ctx, slot.slotId), err => err.code === 'NOT_FOUND');
  // Generic object routes must not expose or delete wrapped key slots.
  await assert.rejects(id.drive.downloadObject(alice.ctx, slot.slotId), err => err.code === 'NOT_FOUND');
  await assert.rejects(id.drive.deleteObject(alice.ctx, slot.slotId), err => err.code === 'NOT_FOUND');
  await assert.rejects(id.drive.createKeySlot(alice.ctx, slotEnvelope, { slotId }), err => err.code === 'CONFLICT');

  const manifestId = manifestObjectId(alice.accountId);
  await assert.rejects(id.drive.createKeySlot(alice.ctx, slotEnvelope, { slotId: manifestId }),
    err => err.code === 'INVALID_INPUT');
  const manifestScope = { accountId: alice.accountId, objectId: manifestId };
  const obj1Id = newId();
  const obj1 = seal(Buffer.from('v1'), masterKey,
    { accountId: alice.accountId, objectId: obj1Id });
  const uploaded = await id.drive.uploadObject(alice.ctx, obj1, { kind: 'file_version', objectId: obj1Id });
  await assert.rejects(id.drive.downloadObject(bob.ctx, uploaded.objectId), err => err.code === 'NOT_FOUND');
  await assert.rejects(id.drive.deleteObject(bob.ctx, uploaded.objectId), err => err.code === 'NOT_FOUND');

  let manifest = emptyManifest();
  const fileId = newId();
  manifest = createFile(manifest, {
    fileId, nameEnvelope: encryptNodeField('secret.txt', masterKey, { accountId: alice.accountId, objectId: fileId, field: 'name' }),
    mimeEnvelope: encryptNodeField('text/plain', masterKey, { accountId: alice.accountId, objectId: fileId, field: 'mime' }),
    objectId: uploaded.objectId, bytes: obj1.length,
  });
  const first = await id.drive.putManifest(alice.ctx, encryptManifest(manifest, masterKey, manifestScope), 0);
  assert.equal(first.manifestVersion, 1);
  await assert.rejects(id.drive.putManifest(alice.ctx, encryptManifest(manifest, masterKey, manifestScope), 0),
    err => err.code === 'CONFLICT');
  assert.deepEqual(decryptManifest(await id.drive.getManifest(alice.ctx), masterKey, manifestScope), manifest);
  assert.equal(await id.drive.getManifest(bob.ctx), null);

  // Version 2 replaces only the encrypted manifest control object, keeping v1 blob.
  const obj2Id = newId();
  const obj2 = seal(Buffer.from('v2'), masterKey,
    { accountId: alice.accountId, objectId: obj2Id });
  const uploaded2 = await id.drive.uploadObject(alice.ctx, obj2, { objectId: obj2Id });
  manifest = addFileVersion(manifest, { fileId, objectId: uploaded2.objectId, bytes: obj2.length });
  const second = await id.drive.putManifest(alice.ctx, encryptManifest(manifest, masterKey, manifestScope), 1);
  assert.equal(second.manifestVersion, 2);
  assert.equal(manifest.files[0].versions.length, 2);
  assert.deepEqual(unseal(await id.drive.downloadObject(alice.ctx, uploaded.objectId),
    masterKey, { accountId: alice.accountId, objectId: uploaded.objectId }), Buffer.from('v1'));

  const state = await id.drive.state(alice.ctx);
  assert.equal(state.manifestObjectId, manifestId);
  assert.equal(state.manifestVersion, 2);
  assert.equal(state.usageBytes, slotEnvelope.length + obj1.length + obj2.length + encryptManifest(manifest, masterKey, manifestScope).length);
  assert.equal(state.quotaBytes, 4096);

  // Administrator adjusts operational quota only; cannot access user envelopes.
  const provision = await id.admins.provision({ email: 'drive-admin@example.test', password: PASSWORD, role: 'security-admin' });
  await id.admins.confirmMfa({ adminId: provision.adminId, totpCode: totpCode(provision.secret) });
  const adminSession = await id.admins.authenticate({
    email: 'drive-admin@example.test', password: PASSWORD, totpCode: totpCode(provision.secret),
  });
  const adminCtx = await id.adminSessions.authenticate(adminSession.token, { realm: 'admin' });
  await assert.rejects(id.drive.state(adminCtx), err => err.code === 'FORBIDDEN');
  await assert.rejects(id.drive.getManifest(adminCtx), err => err.code === 'FORBIDDEN');
  await assert.rejects(id.drive.downloadObject(adminCtx, uploaded.objectId), err => err.code === 'FORBIDDEN');
  await id.drive.setQuota(alice.accountId, 2048, adminCtx);
  assert.equal((await id.drive.state(alice.ctx)).quotaBytes, 2048);
  const oversizeId = newId();
  const oversize = seal(Buffer.alloc(2000, 0x5a), masterKey, { accountId: alice.accountId, objectId: oversizeId });
  await assert.rejects(id.drive.uploadObject(alice.ctx, oversize, { objectId: oversizeId }),
    err => err.code === 'QUOTA_EXCEEDED');
  await assert.rejects(id.drive.downloadObject(alice.ctx, oversizeId), err => err.code === 'NOT_FOUND');

  // Revoking the user session invalidates every Drive operation.
  id.userSessions.revoke(alice.session.token);
  await assert.rejects(id.drive.state(alice.ctx), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.drive.getManifest(alice.ctx), err => err.code === 'UNAUTHENTICATED');
  await assert.rejects(id.drive.downloadObject(alice.ctx, uploaded.objectId), err => err.code === 'UNAUTHENTICATED');
  assert.equal((await id.audit.verify()).valid, true);
});
