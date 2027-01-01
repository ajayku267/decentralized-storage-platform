import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { Errors } from './errors.js';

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

// Serves the compiled development admin dashboard from the same origin as the
// admin API. No remote assets, no source maps, strict CSP.
export async function handleAdminDashboard({ req, res, path, method, adminDashboardDir }) {
  if (method !== 'GET' || (path !== '/control' && !path.startsWith('/control/'))) return false;
  if (!adminDashboardDir) throw Errors.notFound('Admin dashboard build not available');
  const root = resolve(adminDashboardDir);
  const relative = path === '/control' ? 'index.html' : normalize(path.slice('/control/'.length));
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
    throw Errors.notFound('Admin dashboard build not available');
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
