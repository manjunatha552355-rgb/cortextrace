// Endpoint offline disk buffer (item 17 behaviour 4): batches wait on disk until the server acknowledges them.
// One file per batch (`<seq>.json`, written atomically), so a crash or restart loses nothing and a flush resends the
// same batch id (the server de-duplicates by batch and event id). Caps: 1 GB and 7 days; when either is exceeded the
// OLDEST batches are dropped first and the loss is reported (audit entry + metric by the caller) - never silently.
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { AgentEvent } from '../core/schema.ts';

export const BUFFER_LIMITS = { max_bytes: 1024 ** 3, max_age_ms: 7 * 86_400_000 } as const;

export interface BufferedBatch { batch_id: string; device_seq: number; queued_at: number; events: AgentEvent[] }
export interface DropReport { reason: 'size' | 'age'; batches: number; events: number; bytes: number; oldest_ts: number | null }
export interface BufferStats { batches: number; events: number; bytes: number; oldest_queued_at: number | null; dropped_batches: number; dropped_events: number }

interface Meta { dropped_batches: number; dropped_events: number }

export class OfflineBuffer {
  readonly dir: string;
  private max_bytes: number;
  private max_age_ms: number;
  private now: () => number;
  private meta: Meta = { dropped_batches: 0, dropped_events: 0 };
  /** called for every drop, so the engine can audit it and count a metric */
  onDrop: (r: DropReport) => void = () => {};

  constructor(dir: string, o: { max_bytes?: number; max_age_ms?: number; now?: () => number } = {}) {
    this.dir = dir;
    this.max_bytes = o.max_bytes ?? BUFFER_LIMITS.max_bytes;
    this.max_age_ms = o.max_age_ms ?? BUFFER_LIMITS.max_age_ms;
    this.now = o.now ?? Date.now;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { this.meta = JSON.parse(readFileSync(join(dir, 'meta.json'), 'utf8')); } catch { /* first run */ }
    // a crash between write and rename leaves a .tmp file: it was never acknowledged to anyone, drop it
    for (const f of readdirSync(dir)) if (f.endsWith('.tmp')) { try { unlinkSync(join(dir, f)); } catch { /* ignore */ } }
  }

  private files(): string[] { return readdirSync(this.dir).filter((f) => /^\d{12}\.json$/.test(f)).sort(); }

  /** Queues a batch (atomic write), then enforces the caps. */
  push(b: Omit<BufferedBatch, 'queued_at'>): void {
    const file = join(this.dir, `${String(b.device_seq).padStart(12, '0')}.json`);
    writeFileSync(`${file}.tmp`, JSON.stringify({ ...b, queued_at: this.now() }), { mode: 0o600 });
    renameSync(`${file}.tmp`, file);
    this.enforce();
  }

  /** Oldest queued batch, or null. A corrupt file is removed and reported as a drop (it cannot be sent). */
  peek(): BufferedBatch | null {
    for (const f of this.files()) {
      try { return JSON.parse(readFileSync(join(this.dir, f), 'utf8')) as BufferedBatch; } catch {
        this.drop([f], 'size');
      }
    }
    return null;
  }

  /** The server acknowledged this batch: remove it. */
  ack(seq: number): void { try { unlinkSync(join(this.dir, `${String(seq).padStart(12, '0')}.json`)); } catch { /* already gone */ } }

  stats(): BufferStats {
    let events = 0, bytes = 0, oldest: number | null = null;
    const fs = this.files();
    for (const f of fs) {
      bytes += statSync(join(this.dir, f)).size;
      try { const b = JSON.parse(readFileSync(join(this.dir, f), 'utf8')) as BufferedBatch; events += b.events.length; oldest = oldest == null ? b.queued_at : Math.min(oldest, b.queued_at); } catch { /* counted by peek */ }
    }
    return { batches: fs.length, events, bytes, oldest_queued_at: oldest, dropped_batches: this.meta.dropped_batches, dropped_events: this.meta.dropped_events };
  }

  /** Drops oldest-first while over the age cap or the size cap. */
  enforce(): void {
    const now = this.now();
    const fs = this.files();
    const info = fs.map((f) => { const p = join(this.dir, f); let q = now; try { q = (JSON.parse(readFileSync(p, 'utf8')) as BufferedBatch).queued_at; } catch { /* treated as new */ } return { f, size: statSync(p).size, q }; });
    const aged = info.filter((i) => now - i.q > this.max_age_ms).map((i) => i.f);
    if (aged.length) this.drop(aged, 'age');
    let rest = info.filter((i) => !aged.includes(i.f));
    let total = rest.reduce((n, i) => n + i.size, 0);
    const over: string[] = [];
    // always keep the newest batch: a single batch larger than the cap is still the most recent evidence
    while (total > this.max_bytes && rest.length > 1) { const o = rest.shift()!; over.push(o.f); total -= o.size; }
    if (over.length) this.drop(over, 'size');
  }

  private drop(files: string[], reason: DropReport['reason']) {
    let events = 0, bytes = 0, oldest: number | null = null;
    for (const f of files) {
      const p = join(this.dir, f);
      if (!existsSync(p)) continue;
      bytes += statSync(p).size;
      try { const b = JSON.parse(readFileSync(p, 'utf8')) as BufferedBatch; events += b.events.length; for (const e of b.events) oldest = oldest == null ? e.timestamp : Math.min(oldest, e.timestamp); } catch { /* unreadable: counted as a batch only */ }
      try { unlinkSync(p); } catch { /* ignore */ }
    }
    this.meta.dropped_batches += files.length;
    this.meta.dropped_events += events;
    writeFileSync(`${join(this.dir, 'meta.json')}.tmp`, JSON.stringify(this.meta), { mode: 0o600 });
    renameSync(`${join(this.dir, 'meta.json')}.tmp`, join(this.dir, 'meta.json'));
    this.onDrop({ reason, batches: files.length, events, bytes, oldest_ts: oldest });
  }
}
