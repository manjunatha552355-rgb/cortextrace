// Item 31 (user-space part): a watchdog that keeps the engine running, and a heartbeat file the engine touches so the
// watchdog can spot a hung engine. A deliberate stop (the engine writes stop.requested first) is not restarted;
// anything else is, with backoff, and every restart is recorded in restarts.jsonl (the engine audits unseen
// entries at start). A process killed by memory pressure is restarted and logged, not reported as tampering.
// Limit: both processes run as the same user, so a determined user can kill both; the OS service (restart policy,
// protected process) is the privileged protection - manual checks.
import { spawn, type ChildProcess } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export interface WatchdogOptions {
  command: string; args: string[]; dir: string;
  /** the engine must touch the heartbeat file at least this often; older means hung, and it is killed (default 30 s) */
  heartbeat_stale_ms?: number; backoff_ms?: number; max_backoff_ms?: number;
  /** more restarts than this inside the window: stop and record gave_up (a crash loop is not helped by looping) */
  max_restarts?: number; window_ms?: number;
}

export const heartbeat = (dir: string) => writeFileSync(join(dir, 'heartbeat'), String(Date.now()));
export const requestStop = (dir: string) => writeFileSync(join(dir, 'stop.requested'), String(Date.now()));

export class Watchdog {
  private o: Required<WatchdogOptions>;
  private child: ChildProcess | null = null;
  private stopped = false;
  private starts: number[] = [];
  private timer: NodeJS.Timeout | null = null;
  private delay: NodeJS.Timeout | null = null;
  restarts = 0;
  gaveUp = false;

  constructor(o: WatchdogOptions) {
    this.o = { heartbeat_stale_ms: 30_000, backoff_ms: 500, max_backoff_ms: 30_000, max_restarts: 10, window_ms: 600_000, ...o };
  }

  private log(entry: Record<string, unknown>) { appendFileSync(join(this.o.dir, 'restarts.jsonl'), `${JSON.stringify({ at: Date.now(), ...entry })}\n`); }

  start() {
    try { unlinkSync(join(this.o.dir, 'stop.requested')); } catch { /* none */ }
    this.spawnChild();
    this.timer = setInterval(() => this.checkHeartbeat(), Math.max(200, this.o.heartbeat_stale_ms / 3));
    this.timer.unref();
    return this;
  }

  private spawnChild() {
    if (this.stopped) return;
    const now = Date.now();
    this.starts = this.starts.filter((t) => now - t < this.o.window_ms);
    if (this.starts.length >= this.o.max_restarts) { this.gaveUp = true; this.log({ event: 'gave_up', restarts_in_window: this.starts.length }); return; }
    this.starts.push(now);
    try { writeFileSync(join(this.o.dir, 'heartbeat'), String(now)); } catch { /* ignore */ }
    const c = spawn(this.o.command, this.o.args, { stdio: 'ignore' });
    this.child = c;
    c.on('exit', (code, signal) => {
      if (this.child === c) this.child = null;
      if (this.stopped) return;
      if (existsSync(join(this.o.dir, 'stop.requested'))) { this.log({ event: 'stopped', code, signal, deliberate: true }); this.stopped = true; return; }
      this.restarts++;
      const wait = Math.min(this.o.max_backoff_ms, this.o.backoff_ms * 2 ** Math.max(0, this.starts.length - 1));
      this.log({ event: 'restart', code, signal, cause: signal === 'SIGKILL' ? 'killed (signal or memory pressure)' : code === 0 ? 'exited without a stop request' : 'crashed', wait_ms: wait });
      this.delay = setTimeout(() => this.spawnChild(), wait);
      this.delay.unref();
    });
  }

  private checkHeartbeat() {
    if (!this.child || this.stopped) return;
    try {
      if (Date.now() - statSync(join(this.o.dir, 'heartbeat')).mtimeMs > this.o.heartbeat_stale_ms) { this.log({ event: 'hung', pid: this.child.pid }); this.child.kill('SIGKILL'); }
    } catch { /* no heartbeat file yet */ }
  }

  /** deliberate stop of the watchdog and its child */
  stop() {
    this.stopped = true;
    if (this.timer) clearInterval(this.timer);
    if (this.delay) clearTimeout(this.delay);
    this.child?.kill();
  }
}

/** Restart records from line index `from` on (the engine keeps the cursor). */
export function readRestarts(dir: string, from = 0): { entries: Record<string, unknown>[]; next: number } {
  try {
    const lines = readFileSync(join(dir, 'restarts.jsonl'), 'utf8').split('\n').filter(Boolean);
    return { entries: lines.slice(from).map((l) => JSON.parse(l)), next: lines.length };
  } catch { return { entries: [], next: from }; }
}
