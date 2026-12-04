// Static serving of the web console (console/, built by `npm run build:console` into dist/console) under /console/.
// Text assets only (Res.body is a string; the build fails on anything else). No secret is in these files: the console
// is a plain SPA that signs in through the existing OIDC/SAML routes and calls /v2 with a bearer token, so serving it
// needs no authentication; every data route keeps its own guard (see tests/wsc-console.test.ts).
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Res } from './app.ts';

/** Strict CSP: no inline script, no inline style element, no eval, same-origin API calls only. */
export const CONSOLE_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";
export const CONSOLE_TEXT_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml',
  '.json': 'application/json', '.txt': 'text/plain; charset=utf-8', '.webmanifest': 'application/manifest+json',
};
const SECURITY = {
  'content-security-policy': CONSOLE_CSP, 'strict-transport-security': 'max-age=63072000; includeSubDomains', 'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer', 'cross-origin-opener-policy': 'same-origin', 'cross-origin-resource-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
};
const REPO_ROOT = fileURLToPath(new URL('../', import.meta.url));

const text = (status: number, body: string, extra: Record<string, string> = {}): Res => ({ status, body, headers: { ...SECURITY, 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...extra } });

/** null when the path is not under /console (the API pipeline handles it). */
export function serveConsole(cfg: { enabled: boolean; dir: string }, method: string, pathname: string): Res | null {
  if (pathname !== '/console' && !pathname.startsWith('/console/')) return null;
  if (!cfg.enabled) return text(404, 'not found');
  if (method !== 'GET' && method !== 'HEAD') return text(405, 'method not allowed', { allow: 'GET, HEAD' });
  if (pathname === '/console') return text(308, '', { location: '/console/' });
  const dir = resolve(REPO_ROOT, cfg.dir);
  const index = join(dir, 'index.html');
  if (!existsSync(index)) return text(503, 'the web console is not built on this server (run: npm run build:console)');
  let rel: string;
  try { rel = decodeURIComponent(pathname.slice('/console/'.length)); } catch { return text(400, 'bad path'); }
  if (rel.includes('\0') || rel.includes('\\') || rel.split('/').includes('..')) return text(400, 'bad path');
  const file = normalize(join(dir, rel));
  if (file !== dir && !file.startsWith(dir + sep)) return text(400, 'bad path');
  const ext = extname(rel).toLowerCase();
  let target = file;
  if (rel === '' || rel.endsWith('/')) target = index;
  else if (!ext) target = index; // SPA route (/console/devices/d_1): the router in the page resolves it
  else if (!(ext in CONSOLE_TEXT_TYPES) || !existsSync(file) || !statSync(file).isFile()) return text(404, 'not found');
  const type = CONSOLE_TEXT_TYPES[extname(target).toLowerCase()]!;
  // hashed build assets never change; everything else must be revalidated so a new build shows at once
  const cache = rel.startsWith('assets/') ? 'public, max-age=31536000, immutable' : 'no-cache';
  return { status: 200, body: method === 'HEAD' ? '' : readFileSync(target, 'utf8'), headers: { ...SECURITY, 'content-type': type, 'cache-control': cache } };
}
