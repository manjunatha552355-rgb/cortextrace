// Item 31 (user-space part): integrity of the app files and the config at start and on a timer.
// - File hashes come from a manifest signed by the release publisher (Ed25519), so editing the manifest is detected too.
// - The config legitimately changes through the engine's own authorised write path, which re-baselines it; any other
//   change (an agent or user editing config.json) no longer matches the baseline and is reported.
// A failed check is CRITICAL and makes the gate refuse risky actions (fail closed) until the files match again.
// Limit: a process running as the same user can rewrite the baseline file too. Making it unwritable (root-owned
// install dir, protected service, MDM) is the OS-level protection in docs/V2_MANUAL_CHECKS.md.
import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonical } from '../storage/audit.ts';

export interface Manifest { version: 1; files: Record<string, string>; created_at: number }
export interface SignedManifest { manifest: Manifest; signature: string }
export interface Finding { component: string; expected: string | null; actual: string | null; detail: string }
export interface IntegrityResult { ok: boolean; findings: Finding[]; checked_at: number }

const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const DOMAIN = 'cortextrace/integrity/v1\n';
export const signManifest = (m: Manifest, key: KeyObject): SignedManifest => ({ manifest: m, signature: sign(null, Buffer.from(DOMAIN + canonical(m)), key).toString('base64') });
export const verifyManifest = (s: SignedManifest, publisher: KeyObject): Manifest | null =>
  s?.manifest?.version === 1 && verify(null, Buffer.from(DOMAIN + canonical(s.manifest)), publisher, Buffer.from(String(s.signature), 'base64')) ? s.manifest : null;

/** Builds a manifest of the given files (relative to root) for the release pipeline. */
export const buildManifest = (root: string, rels: string[], now = Date.now()): Manifest => ({ version: 1, created_at: now, files: Object.fromEntries(rels.map((r) => [r, sha(readFileSync(join(root, r)))])) });

export class IntegrityMonitor {
  private o: { root: string; manifest: Manifest; configFile: string | null; stateFile: string | null; interval_ms: number; onChange: (r: IntegrityResult) => void; now: () => number };
  private timer: NodeJS.Timeout | null = null;
  private configBaseline: string | null = null;
  private lastSig = '';
  last: IntegrityResult | null = null;

  constructor(o: { root: string; manifest: Manifest; configFile?: string | null; stateFile?: string | null; interval_ms?: number; onChange: (r: IntegrityResult) => void; now?: () => number }) {
    this.o = { configFile: null, stateFile: null, interval_ms: 600_000, now: Date.now, ...o };
    try { if (this.o.stateFile) this.configBaseline = JSON.parse(readFileSync(this.o.stateFile, 'utf8')).config_sha256 ?? null; } catch { /* first run */ }
    if (this.configBaseline == null) this.rebaselineConfig(); // first start on this device: the config as installed is the baseline
  }

  private configHash() { return this.o.configFile && existsSync(this.o.configFile) ? sha(readFileSync(this.o.configFile)) : null; }

  /** Call after an authorised config write (the engine's own update path). */
  rebaselineConfig() {
    this.configBaseline = this.configHash() ?? 'absent';
    if (this.o.stateFile) { writeFileSync(`${this.o.stateFile}.tmp`, JSON.stringify({ config_sha256: this.configBaseline }), { mode: 0o600 }); renameSync(`${this.o.stateFile}.tmp`, this.o.stateFile); }
  }

  check(): IntegrityResult {
    const findings: Finding[] = [];
    for (const [rel, want] of Object.entries(this.o.manifest.files)) {
      const p = join(this.o.root, rel);
      let got: string | null = null;
      try { got = sha(readFileSync(p)); } catch { /* missing */ }
      if (got !== want) findings.push({ component: `file:${rel}`, expected: want, actual: got, detail: got ? 'file content changed' : 'file is missing' });
    }
    if (this.o.configFile) {
      const got = this.configHash() ?? 'absent';
      if (got !== this.configBaseline) findings.push({ component: 'config', expected: this.configBaseline, actual: got === 'absent' ? null : got, detail: 'config changed outside the engine' });
    }
    const r = { ok: findings.length === 0, findings, checked_at: this.o.now() };
    this.last = r;
    const sig = JSON.stringify(findings.map((f) => [f.component, f.actual]));
    if (sig !== this.lastSig) { this.lastSig = sig; this.o.onChange(r); } // report each distinct state once, including recovery
    return r;
  }

  /** a reason while the last check failed, else null (the gate's fail-closed hook) */
  failure(): string | null { return this.last && !this.last.ok ? this.last.findings.map((f) => f.component).join(', ') : null; }

  start() { this.check(); this.timer = setInterval(() => this.check(), this.o.interval_ms); this.timer.unref(); return this; }
  stop() { if (this.timer) clearInterval(this.timer); this.timer = null; }
}
