import test from 'node:test';
import assert from 'node:assert/strict';
import * as uiCrypto from '../drive-ui/src/crypto.ts';
import {
  generateMasterKey, generateRecoveryKey, deriveKekFromRecoveryKey,
  deriveKekFromPassphrase, wrapMasterKey, unwrapMasterKey,
  encryptNodeField, decryptNodeField, encryptManifest, decryptManifest,
} from '../src/drive/crypto.js';
import { seal, unseal } from '../src/envelope.js';
import { newId } from '../src/identity.js';

// Verifies the React dashboard's browser crypto produces and consumes the exact
// same KV01 envelopes, key wrapping and encrypted fields as the Node backend.
test('dashboard WebCrypto and Node backend interoperate on envelopes and fields', async () => {
  const accountId = newId(), objectId = newId(), slotId = newId(), nodeId = newId();
  const masterRaw = generateMasterKey();
  const uiKey = await uiCrypto.importAesKey(masterRaw);
  const scope = { accountId, objectId };
  const payload = new TextEncoder().encode('synthetic User Content · ☃');

  assert.deepEqual(await uiCrypto.unseal(seal(Buffer.from(payload), masterRaw, scope), uiKey, scope), payload);
  assert.deepEqual(unseal(Buffer.from(await uiCrypto.seal(payload, uiKey, scope)), masterRaw, scope), Buffer.from(payload));
  const uiEnvelope = Buffer.from(await uiCrypto.seal(payload, uiKey, scope));
  assert.throws(() => unseal(uiEnvelope, masterRaw, { accountId, objectId: newId() }));

  // Recovery key wrapping: Node wraps, browser unwraps, and vice versa.
  const recoveryKey = generateRecoveryKey();
  const nodeKek = deriveKekFromRecoveryKey(recoveryKey);
  const uiKek = await uiCrypto.deriveKekFromRecoveryKey(recoveryKey);
  const slotScope = { accountId, objectId: slotId };
  const nodeWrapped = wrapMasterKey(masterRaw, nodeKek, { accountId, slotId });
  assert.deepEqual(Buffer.from(await uiCrypto.unwrapMasterKey(nodeWrapped, uiKek, slotScope)), masterRaw);
  const uiWrapped = Buffer.from(await uiCrypto.wrapMasterKey(masterRaw, uiKek, slotScope));
  assert.deepEqual(unwrapMasterKey(uiWrapped, nodeKek, { accountId, slotId }), masterRaw);

  // Passphrase KEK derivation (PBKDF2) matches too.
  const salt = Buffer.alloc(16, 0x77);
  const passphrase = 'a-long-synthetic-passphrase';
  const nodePassKek = await deriveKekFromPassphrase(passphrase, salt, 100_000);
  const uiPassKek = await uiCrypto.deriveKekFromPassphrase(passphrase, salt, 100_000);
  const passWrapped = wrapMasterKey(masterRaw, nodePassKek, { accountId, slotId });
  assert.deepEqual(Buffer.from(await uiCrypto.unwrapMasterKey(passWrapped, uiPassKek, slotScope)), masterRaw);

  // Encrypted node fields and manifest.
  const nodeField = encryptNodeField('Roadmap ☃.txt', masterRaw, { accountId, objectId: nodeId, field: 'name' });
  assert.equal(await uiCrypto.decryptField(nodeField, uiKey, { accountId, objectId: nodeId }, 'name'), 'Roadmap ☃.txt');
  const uiField = await uiCrypto.encryptField('Budget.pdf', uiKey, { accountId, objectId: nodeId }, 'name');
  assert.equal(decryptNodeField(uiField, masterRaw, { accountId, objectId: nodeId, field: 'name' }), 'Budget.pdf');

  const manifest = { v: 1, folders: [], files: [] };
  const nodeManifest = encryptManifest(manifest, masterRaw, { accountId, objectId });
  assert.deepEqual(JSON.parse(new TextDecoder().decode(
    await uiCrypto.unseal(nodeManifest, uiKey, scope))), manifest);
  const uiManifest = Buffer.from(await uiCrypto.seal(new TextEncoder().encode(JSON.stringify(manifest)), uiKey, scope));
  assert.deepEqual(decryptManifest(uiManifest, masterRaw, { accountId, objectId }), manifest);
  assert.equal(await uiCrypto.decryptField('tampered', uiKey, { accountId, objectId: nodeId }, 'name')
    .then(() => 'accepted', () => 'rejected'), 'rejected');
});
