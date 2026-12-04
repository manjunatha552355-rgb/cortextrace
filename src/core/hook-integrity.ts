// Hook integrity (item 31, red-team RT-FLT-06): notices when the hook entries CorteXtrace installed in an agent's config are
// removed or altered by anything other than CorteXtrace itself, and raises protection_disabled {component hooks, route
// hooks_removed} (CRITICAL), with an audit entry and a system alert. The adapters say which integrations are installed
// (`integrations()`), and our own entries are fingerprinted, so an edit that keeps the entry but changes what it runs is
// caught too. Two triggers: a periodic poll, and the sensor's file_activity event for the config path (which also names the
// process). CorteXtrace's own install, uninstall and refresh are audited and re-baseline the expected state first, so they
// are never flagged. Nothing is reinstalled: the alert comes first and a person decides (the spec asks for detection).
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { AgentAdapter as Adapter, IntegrationStatus } from '../adapters/types.ts';
import type { AuditInput } from './schema.ts';

export interface HookIntegrityDeps {
  adapters(): Adapter[];
  home(): string;
  audit(a: AuditInput): { seq: number } | void;
  emit(e: { event_type: 'protection_disabled'; source: 'engine'; agent_type: 'cortextrace'; severity: 'CRITICAL'; payload: Record<string, unknown> }): void;
  alert(ruleId: string, title: string, reason: string): void;
  escalate?(detail: string): void;
  /** the process name for a pid, when the engine knows it */
  processName?(pid: number): string | null;
  stopped?(): boolean;
}
interface Base { adapter: string; id: string; file: string; fp: string }
const key = (adapter: string, id: string) => `${adapter}/${id}`;
const norm = (p: string) => (process.platform === 'win32' ? resolve(p).toLowerCase() : resolve(p));

/** The lines or strings of a config file that are ours (they carry the CorteXtrace source marker), fingerprinted. */
export function ourFingerprint(file: string): string {
  if (!existsSync(file)) return '';
  let text = '';
  try { text = readFileSync(file, 'utf8'); } catch { return ''; }
  const mine: string[] = [];
  const walk = (v: unknown) => {
    if (typeof v === 'string') { if (/src=cortextrace|cortextrace/i.test(v) && v.length < 20_000) mine.push(v); }
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === 'object') Object.values(v).forEach(walk);
  };
  try { walk(JSON.parse(text)); } catch { for (const l of text.split(/\r?\n/)) if (/cortextrace/i.test(l)) mine.push(l.trim()); }
  return createHash('sha256').update(mine.sort().join('\n')).digest('hex');
}

export class HookIntegrity {
  private d: HookIntegrityDeps;
  private base = new Map<string, Base>();
  constructor(d: HookIntegrityDeps) { this.d = d; }

  private statuses(): { adapter: string; s: IntegrationStatus }[] {
    const out: { adapter: string; s: IntegrationStatus }[] = [];
    for (const a of this.d.adapters()) { try { for (const s of a.integrations?.(this.d.home()) ?? []) out.push({ adapter: a.id, s }); } catch { /* an adapter that cannot read its config reports nothing */ } }
    return out;
  }

  /** The expected state is what is installed now. Called at start and after every CorteXtrace install, uninstall or refresh (each audited), so those are never flagged. */
  rebaseline() {
    this.base.clear();
    for (const { adapter, s } of this.statuses()) if (s.installed) this.base.set(key(adapter, s.id), { adapter, id: s.id, file: s.file, fp: ourFingerprint(s.file) });
  }

  /** Watched config paths (for the sensor trigger). */
  watches(path: string): boolean { const n = norm(path); return [...this.base.values()].some((b) => norm(b.file) === n); }

  /** The sensor saw a file change at `path`: check at once when it is one of ours, naming the process. */
  onFileActivity(path: string, pid: number | null) { if (this.watches(path)) this.check({ file: path, pid }); }

  /** Compares the configs with the baseline. Each change is raised once: the baseline moves to what was found, so polls and a burst of sensor events for the same change add nothing. */
  check(by: { file?: string; pid?: number | null } = {}): number {
    if (this.d.stopped?.()) return 0;
    const now = new Map(this.statuses().map((x) => [key(x.adapter, x.s.id), x.s]));
    let raised = 0;
    for (const [k, b] of [...this.base]) {
      const cur = now.get(k);
      const removed = !cur || !cur.installed;
      const fp = removed ? '' : ourFingerprint(cur.file);
      if (!removed && fp === b.fp) continue;
      if (removed) this.base.delete(k); else this.base.set(k, { ...b, fp });
      this.raise(b, removed ? 'removed' : 'altered', by);
      raised++;
    }
    // something that is installed but was never ours to watch (installed by hand, or restored by an admin) becomes the new baseline without an alert
    for (const [k, s] of now) if (s.installed && !this.base.has(k)) { const adapter = k.slice(0, k.indexOf('/')); this.base.set(k, { adapter, id: s.id, file: s.file, fp: ourFingerprint(s.file) }); }
    return raised;
  }

  private raise(b: Base, what: 'removed' | 'altered', by: { file?: string; pid?: number | null }) {
    const pid = by.pid ?? null;
    const proc = pid != null ? this.d.processName?.(pid) ?? null : null;
    const seq = this.d.audit({
      actor: { type: 'system', id: 'hook-integrity', role: null, via: 'engine' }, action: `integration.hooks_${what}`, category: 'protection', target: key(b.adapter, b.id), subject: b.adapter,
      reason: `the CorteXtrace hook entries in ${b.file} were ${what} outside CorteXtrace${pid != null ? ` (process ${pid}${proc ? ` ${proc}` : ''})` : ''}`, after: { file: b.file, pid, process: proc },
    });
    this.d.emit({
      event_type: 'protection_disabled', source: 'engine', agent_type: 'cortextrace', severity: 'CRITICAL',
      payload: { component: 'hooks', route: 'hooks_removed', by: 'unknown', audit_seq: seq && typeof seq === 'object' && seq.seq > 0 ? seq.seq : null, file: b.file, ...(pid != null ? { pid } : {}), ...(proc ? { process_name: proc } : {}), change: what },
    });
    this.d.alert('hooks.removed', `CorteXtrace hooks ${what}`, `The CorteXtrace hook entries in ${b.file} were ${what} by something other than CorteXtrace${pid != null ? ` (process ${pid}${proc ? ` ${proc}` : ''})` : ''}. ${b.adapter} actions are no longer all seen until they are reinstalled.`);
    this.d.escalate?.(`hooks ${what}: ${b.file}`);
  }
}
