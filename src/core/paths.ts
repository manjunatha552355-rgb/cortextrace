import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

/** The per-user data directory, ignoring CORTEXTRACE_HOME. Matches Electron's userData for productName "Cortextrace". */
export function platformDataDir() {
  if (process.platform === 'win32') return join(process.env.APPDATA ?? join(homedir(), 'AppData', 'Roaming'), 'Cortextrace');
  if (process.platform === 'darwin') return join(homedir(), 'Library', 'Application Support', 'Cortextrace');
  return join(process.env.XDG_CONFIG_HOME ?? join(homedir(), '.config'), 'Cortextrace');
}

export const isPlatformDataDir = (dir: string) => {
  const norm = (p: string) => (process.platform === 'win32' ? resolve(p).toLowerCase() : resolve(p));
  return norm(dir) === norm(platformDataDir());
};
