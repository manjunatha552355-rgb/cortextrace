// Starts a command a person typed. Windows tools installed by npm are .cmd files that only cmd.exe can run, and cmd.exe reads
// spaces, quotes, & and | in arguments as its own: `shell: true` passes them on unescaped. Here a real program is started
// directly, and only a .cmd or .bat file goes through cmd.exe, with every argument escaped (the method of cross-spawn).
import { spawn, type ChildProcess, type SpawnOptions } from 'node:child_process';
import { statSync } from 'node:fs';
import { delimiter, extname, isAbsolute, join, resolve } from 'node:path';

const isFile = (p: string) => { try { return statSync(p).isFile(); } catch { return false; } };

/** The file Windows would start for `cmd`: PATH order, then PATHEXT order. Null when there is none. */
export function resolveWindows(cmd: string, env: NodeJS.ProcessEnv, cwd = process.cwd()): string | null {
  const get = (k: string) => Object.entries(env).find(([n]) => n.toUpperCase() === k)?.[1] ?? '';
  const exts = (get('PATHEXT') || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean);
  const names = exts.some((e) => e.toLowerCase() === extname(cmd).toLowerCase()) ? [cmd] : exts.map((e) => cmd + e);
  const dirs = isAbsolute(cmd) || /[\\/]/.test(cmd) ? [''] : get('PATH').split(delimiter).filter(Boolean);
  for (const d of dirs) for (const n of names) { const p = resolve(cwd, join(d.replace(/^"|"$/g, ''), n)); if (isFile(p)) return p; }
  return null;
}

const META = /([()\][%!^"`<>&|;, *?])/g;
const quote = (a: string) => `"${a.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, '$1$1')}"`;
/** Escaped twice: cmd.exe reads the line once, and the .cmd file reads it again when it passes %* on. */
const arg = (a: string) => quote(a).replace(META, '^$1').replace(META, '^$1');

export function spawnCommand(cmd: string, args: string[], o: SpawnOptions = {}): ChildProcess {
  if (process.platform !== 'win32') return spawn(cmd, args, o);
  const env = o.env ?? process.env;
  const file = resolveWindows(cmd, env, o.cwd ? String(o.cwd) : undefined);
  if (!file || !/\.(?:cmd|bat)$/i.test(file)) return spawn(file ?? cmd, args, o);
  if (args.some((a) => /[\r\n]/.test(a))) throw new Error(`${cmd}: a .cmd file cannot take an argument with a line break`);
  const line = [file.replace(META, '^$1'), ...args.map(arg)].join(' ');
  return spawn(process.env.ComSpec ?? 'cmd.exe', ['/d', '/s', '/c', `"${line}"`], { ...o, windowsVerbatimArguments: true });
}
