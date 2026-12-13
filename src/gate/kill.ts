import { execFile } from 'node:child_process';
import { constants, setPriority } from 'node:os';
import { join } from 'node:path';

const alive = (pid: number) => {
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === 'EPERM'; }
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Terminates a process tree (item 4). `pids` should list the root and its known descendants (from the process
 * tracker), children first or in any order.
 *  - Unix: SIGTERM to all, wait up to `graceMs`, then SIGKILL whatever is left.
 *  - Windows: one `taskkill /T /F` for all of them, which walks the trees itself (no native code; TerminateJobObject needs one).
 * Never touches our own process or its parent.
 */
export async function killTree(pids: number[], graceMs: number): Promise<{ survivors: number[] }> {
  const targets = [...new Set(pids)].filter((p) => Number.isInteger(p) && p > 1 && p !== process.pid && p !== process.ppid);
  if (!targets.length) return { survivors: [] };
  if (process.platform === 'win32') {
    const taskkill = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'taskkill.exe');
    await new Promise<void>((r) => {
      const k = execFile(taskkill, ['/T', '/F', ...targets.flatMap((pid) => ['/PID', String(pid)])], { windowsHide: true }, () => r());
      // a runaway agent may be using every core: without this the kill waits seconds for its turn
      try { setPriority(k.pid!, constants.priority.PRIORITY_HIGH); } catch { /* not started, or already done */ }
    });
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
