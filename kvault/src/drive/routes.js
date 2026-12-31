import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { MAX_ENVELOPE_BYTES } from '../envelope.js';
import { Errors } from '../kinetik-id/errors.js';

const MAX_OBJECT_BODY = MAX_ENVELOPE_BYTES + 64;
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};

// All Drive routes require a verified user session; ctx is re-verified by
// DriveService and StorageGateway on every operation. Only opaque KV01
// envelopes cross the wire; plaintext, names, keys and passwords never do.
export async function handleDriveRoute({ req, res, path, method, url, identity, authenticateRequest,
  readBody, readJson, send, sendBinary, maxJsonBytes }) {
  if (!path.startsWith('/v1/drive/')) return false;
  if (!identity.drive) throw Errors.notFound('Drive not configured');

  await routeDrive({ req, res, path, method, url, identity, authenticateRequest,
    readBody, readJson, send, sendBinary, maxJsonBytes });
  return true; // A matched /v1/drive/* path is always handled (or throws).
}

async function routeDrive({ req, res, path, method, url, identity, authenticateRequest,
  readBody, readJson, send, sendBinary, maxJsonBytes }) {
  if (url.searchParams.has('owner') || url.searchParams.has('accountId') || url.searchParams.has('userId')) {
    throw Errors.invalidInput('Ownership is derived from the authenticated session; owner parameters are forbidden');
  }

  if (path === '/v1/drive/state' && method === 'GET') {
    const { ctx } = await authenticateRequest(req, 'user');
    return send(res, 200, await identity.drive.state(ctx));
  }
  if (path === '/v1/drive/manifest' && method === 'GET') {
    const { ctx } = await authenticateRequest(req, 'user');
    const envelope = await identity.drive.getManifest(ctx);
    if (!envelope) throw Errors.notFound('Manifest not initialized');
    return sendBinary(res, 200, envelope, 'application/vnd.kinetik.kvault+binary');
  }
  if (path === '/v1/drive/manifest' && method === 'PUT') {
    const { ctx } = await authenticateRequest(req, 'user', { stateChanging: true });
    const expectedVersion = Number(req.headers['x-kinetik-manifest-version']);
    const envelope = await readBody(req, MAX_OBJECT_BODY);
    return send(res, 200, await identity.drive.putManifest(ctx, envelope, expectedVersion));
  }
  if (path === '/v1/drive/key-slots' && method === 'GET') {
    const { ctx } = await authenticateRequest(req, 'user');
    return send(res, 200, { keySlots: await identity.drive.listKeySlots(ctx) });
  }
  if (path === '/v1/drive/key-slots' && method === 'POST') {
    const { ctx } = await authenticateRequest(req, 'user', { stateChanging: true });
    const body = await readJson(req, maxJsonBytes);
    const label = body.label;
    const slotId = body.slotId;
    const envelope = Buffer.from(body.envelope ?? '', 'base64');
    return send(res, 201, await identity.drive.createKeySlot(ctx, envelope, { label, slotId }));
  }
  const slotMatch = /^\/v1\/drive\/key-slots\/([a-f0-9]{32})$/.exec(path);
  if (slotMatch) {
    const { ctx } = await authenticateRequest(req, 'user', { stateChanging: method === 'DELETE' });
    if (method === 'GET') {
      return sendBinary(res, 200, await identity.drive.getKeySlot(ctx, slotMatch[1]),
        'application/vnd.kinetik.kvault+binary');
    }
    if (method === 'DELETE') {
      return send(res, 200, { deleted: await identity.drive.deleteKeySlot(ctx, slotMatch[1]) });
    }
  }
  if (path === '/v1/drive/objects' && method === 'POST') {
    const { ctx } = await authenticateRequest(req, 'user', { stateChanging: true });
    const kind = req.headers['x-kinetik-object-kind'] ?? 'file_version';
    const objectId = req.headers['x-kinetik-object-id'];
    const envelope = await readBody(req, MAX_OBJECT_BODY);
    return send(res, 201, await identity.drive.uploadObject(ctx, envelope, { kind, objectId }));
  }
  const objectMatch = /^\/v1\/drive\/objects\/([a-f0-9]{32})$/.exec(path);
  if (objectMatch && ['GET', 'DELETE'].includes(method)) {
    const { ctx } = await authenticateRequest(req, 'user', { stateChanging: method === 'DELETE' });
    if (method === 'GET') {
      return sendBinary(res, 200, await identity.drive.downloadObject(ctx, objectMatch[1]),
        'application/vnd.kinetik.kvault+binary');
    }
    return send(res, 200, { deleted: await identity.drive.deleteObject(ctx, objectMatch[1]) });
  }
  throw Errors.notFound();
}

// Serves the compiled development React Drive dashboard from the same origin
// as the API so cookie sessions and CSRF checks work without CORS.
export async function handleDriveDashboard({ req, res, path, method, dashboardDir }) {
  if (method !== 'GET' || (path !== '/drive' && !path.startsWith('/drive/'))) return false;
  if (!dashboardDir) throw Errors.notFound('Dashboard build not available');
  const root = resolve(dashboardDir);
  const relative = path === '/drive' ? 'index.html' : normalize(path.slice('/drive/'.length));
  const file = resolve(join(root, relative));
  if (file !== root && !file.startsWith(root + sep)) throw Errors.forbidden('Invalid dashboard path');
  let target = file;
  try {
    const info = await stat(target);
    if (info.isDirectory()) target = join(target, 'index.html');
  } catch {
    target = join(root, 'index.html'); // SPA client-side routes
  }
  let content;
  try {
    content = await readFile(target);
  } catch {
    throw Errors.notFound('Dashboard build not available');
  }
  res.setHeader('cache-control', 'no-store');
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('content-security-policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
  res.writeHead(200, {
    'content-type': MIME_TYPES[extname(target)] ?? 'application/octet-stream',
    'content-length': content.length,
  });
  res.end(content);
  return true;
}
