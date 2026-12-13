import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';

/**
 * Which renderer URLs may use the IPC bridge and navigate the window (item 34): exactly the packaged renderer page
 * (query and hash ignored), or the dev server's origin. Any other file:// page (e.g. one an agent wrote) is untrusted.
 */
export function isTrustedRendererUrl(url: string, appRoot: string, devUrl: string | undefined): boolean {
  try {
    const u = new URL(url);
    if (devUrl) return u.origin === new URL(devUrl).origin;
    if (u.protocol !== 'file:') return false;
    const norm = (p: string) => (process.platform === 'win32' ? p.toLowerCase() : p);
    return norm(resolve(fileURLToPath(u))) === norm(resolve(join(appRoot, 'renderer', 'index.html')));
  } catch { return false; }
}
