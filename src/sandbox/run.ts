/** Launches a command inside the sandbox (item 39). Fails closed: if the mechanism is unavailable nothing runs. */
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdirSync, openSync, closeSync } from 'node:fs';
import { join } from 'node:path';
import { available, buildLaunch, copyProject, diffTrees, type LaunchSpec, type Profile, type FileChange } from './sandbox.ts';
import { WINDOWS_HELPER_PS1 } from './windows-helper.ts';

export class SandboxUnavailable extends Error {}

export interface RunInput {
  profile: Profile; command: string[]; project: string; home: string; runDir: string; proxyUrl: string | null;
  stdio: 'inherit' | 'log';
  /** extra variable names to pass in (everything else, including API keys and tokens, is dropped) */
  envAllow?: string[];
}
export interface Running { spec: LaunchSpec; child: ChildProcess; done: Promise<{ code: number; changes: FileChange[] }> }

const KEEP = ['LOCALAPPDATA', 'APPDATA', 'USERPROFILE', 'PATH', 'Path', 'PATHEXT', 'SystemRoot', 'windir', 'COMSPEC', 'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TERM', 'USERNAME', 'USER'];
/** The sandboxed agent does not inherit the parent's environment: secrets in it must not leak in. */
export function baseEnv(allow: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of [...KEEP, ...allow]) if (process.env[k] !== undefined) out[k] = process.env[k]!;
  return out;
}

export function runSandboxed(i: RunInput): Running {
  const a = available();
  if (!a.ok) throw new SandboxUnavailable(`sandbox unavailable, so the agent was not started: ${a.detail}`);
  mkdirSync(i.runDir, { recursive: true, mode: 0o700 });
  const spec = buildLaunch({ profile: i.profile, command: i.command, project: i.project, home: i.home, runDir: i.runDir, proxyUrl: i.proxyUrl }, WINDOWS_HELPER_PS1);
  if (i.profile === 'strict') copyProject(i.project, spec.workDir);
  let fd: number | null = null;
  const stdio: ('inherit' | number | 'ignore')[] = i.stdio === 'inherit' ? ['inherit', 'inherit', 'inherit'] : (fd = openSync(join(i.runDir, 'output.log'), 'a', 0o600), ['ignore', fd, fd]);
  const child = spawn(spec.file, spec.args, { cwd: spec.cwd, env: { ...baseEnv(i.envAllow ?? []), ...spec.env }, stdio, windowsHide: true });
  const done = new Promise<{ code: number; changes: FileChange[] }>((resolve) => {
    const fin = (code: number) => {
      if (fd !== null) { try { closeSync(fd); } catch { /* already closed */ } }
      resolve({ code, changes: i.profile === 'strict' ? diffTrees(i.project, spec.workDir) : [] });
    };
    child.on('error', () => fin(127));
    child.on('exit', (c) => fin(c ?? 1));
  });
  return { spec, child, done };
}
