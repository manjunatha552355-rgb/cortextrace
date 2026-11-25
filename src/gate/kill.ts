import { execFile } from 'node:child_process';
import { join } from 'node:path';

const alive = (pid: number) => {
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === 'EPERM'; }
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Terminates a process tree (item 4). `pids` should list the root and its known descendants (from the process
 * tracker), children first or in any order.
 *  - Unix: SIGTERM to all, wait up to `graceMs`, then SIGKILL whatever is left.
 *  - Windows: `taskkill /T /F` per root, which walks the tree itself (no native code; TerminateJobObject needs one).
 * Never touches our own process or its parent.
 */
export async function killTree(pids: number[], graceMs: number): Promise<{ survivors: number[] }> {
  const targets = [...new Set(pids)].filter((p) => Number.isInteger(p) && p > 1 && p !== process.pid && p !== process.ppid);
  if (!targets.length) return { survivors: [] };
  if (process.platform === 'win32') {
    const taskkill = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'taskkill.exe');
    await Promise.all(targets.map((pid) => new Promise<void>((r) => execFile(taskkill, ['/T', '/F', '/PID', String(pid)], { windowsHide: true }, () => r()))));
  } else {
    for (const pid of targets) { try { process.kill(pid, 'SIGTERM'); } catch { /* already gone */ } }
    const until = performance.now() + graceMs;
    while (performance.now() < until && targets.some(alive)) await sleep(100);
    for (const pid of targets.filter(alive)) { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
  }
  // Give the OS a moment to reap, then report what (if anything) survived.
  for (let i = 0; i < 20 && targets.some(alive); i++) await sleep(100);
  return { survivors: targets.filter(alive) };
}
