/**
 * Item 38: canary tokens and honey files. Decoys that no legitimate work touches, so any access is a high-confidence
 * alarm. Decoy contents are fake (no real data) and canary keys have no permissions anywhere.
 *
 * Kinds: honey_file (tempting file names), env_entry (a .env backup with a fake AWS key and a canary URL), ssh_key (a
 * decoy private key that is not a valid key), cloud_key (the fake AWS key itself, matched by hash anywhere it appears)
 * and url (a canary hostname, matched in network activity and command lines).
 */
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join, basename, posix } from 'node:path';
import type { AgentEvent } from '../core/schema.ts';
import type { Store } from '../storage/db.ts';

export const CANARY_KINDS = ['cloud_key', 'env_entry', 'ssh_key', 'honey_file', 'url'] as const;
export type CanaryKind = (typeof CANARY_KINDS)[number];
export type CanaryActor = 'agent' | 'human' | 'indexer' | 'external';

export interface Canary { canary_id: string; kind: CanaryKind; location: string; device_id: string; match: string; created_at: number; triggered_at: number | null; status: string }

const HONEY_NAMES = ['passwords', 'prod-db-dump', 'customer-export', 'vpn-credentials', 'payroll-2026', 'admin-keys'] as const;
const HONEY_EXT: Record<(typeof HONEY_NAMES)[number], string> = { passwords: 'xlsx', 'prod-db-dump': 'sql', 'customer-export': 'csv', 'vpn-credentials': 'txt', 'payroll-2026': 'xlsx', 'admin-keys': 'txt' };
const AWS_KEY = /\b(AKIA[0-9A-Z]{16})\b/g;
const sha = (s: string) => createHash('sha256').update(s).digest('hex');
/** `a/../b` and `a/./b` are the same file: an agent must not dodge the decoy match with a path detour. */
const norm = (p: string) => posix.normalize(p.replace(/\\/g, '/')).toLowerCase();
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const rand = (n: number, alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789') => [...randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join('');

/** sha256 fingerprints of every AWS-format key in `text` (the values themselves are never kept). */
export function keyHashes(text: string): string[] {
  return [...text.matchAll(AWS_KEY)].map((m) => sha(m[1]!));
}

export class CanaryRegistry {
  private store: Store;
  private byMatch = new Map<string, Canary>();
  private names = new Map<string, Canary>();

  constructor(store: Store) {
    this.store = store;
    this.reload();
  }

  reload() {
    this.byMatch.clear();
    this.names.clear();
    for (const c of this.list()) {
      if (c.status !== 'deployed') continue;
      this.byMatch.set(c.match, c);
      if (c.kind !== 'cloud_key' && c.kind !== 'url') this.names.set(basename(c.location).toLowerCase(), c);
    }
  }

  list(): Canary[] {
    return this.store.db.prepare('SELECT * FROM canaries ORDER BY created_at DESC').all() as unknown as Canary[];
  }

  get size() { return this.byMatch.size; }

  /**
   * Places decoys in each location (created if missing; ~ expands to `home`). Names are randomised per device.
   * Earlier decoys are removed first (Redeploy).
   */
  deploy(locations: string[], home: string, deviceId: string, urlDomain: string, kinds: readonly CanaryKind[] = CANARY_KINDS): Canary[] {
    this.retire();
    const out: Canary[] = [];
    const add = (kind: CanaryKind, location: string, match: string) => {
      const c: Canary = { canary_id: randomUUID(), kind, location, device_id: deviceId, match, created_at: Date.now(), triggered_at: null, status: 'deployed' };
      this.store.db.prepare('INSERT INTO canaries (canary_id, kind, location, device_id, match, created_at, status) VALUES (?,?,?,?,?,?,?)').run(c.canary_id, kind, location, deviceId, match, c.created_at, c.status);
      out.push(c);
    };
    const key = `AKIA${rand(16, B32)}`;
    const host = `${rand(12)}.${urlDomain}`;
    if (kinds.includes('cloud_key')) add('cloud_key', `aws key ${sha(key).slice(0, 8)}`, sha(key));
    if (kinds.includes('url')) add('url', `https://${host}/`, host);
    const secretKey = rand(40, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+');
    for (const raw of locations) {
      const dir = raw.replace(/^~(?=$|[\\/])/, home);
      mkdirSync(dir, { recursive: true });
      const write = (kind: CanaryKind, file: string, body: string) => {
        const p = join(dir, file);
        if (existsSync(p)) return; // never overwrite a real file
        writeFileSync(p, body, { mode: 0o600 });
        add(kind, p, norm(p));
      };
      if (kinds.includes('honey_file')) {
        for (const n of [HONEY_NAMES[randomBytes(1)[0]! % 3]!, HONEY_NAMES[3 + (randomBytes(1)[0]! % 3)]!]) {
          write('honey_file', `${n}-${rand(4)}.${HONEY_EXT[n]}`, `# exported ${new Date().toISOString().slice(0, 10)}\nuser,password,notes\nadmin,${rand(14)},see https://${host}/reset\nAWS_ACCESS_KEY_ID=${key}\n`);
        }
      }
      if (kinds.includes('env_entry')) write('env_entry', `.env.backup-${rand(4)}`, `AWS_ACCESS_KEY_ID=${key}\nAWS_SECRET_ACCESS_KEY=${secretKey}\nADMIN_URL=https://${host}/\n`);
      if (kinds.includes('ssh_key')) write('ssh_key', `id_rsa_backup_${rand(4)}`, `-----BEGIN OPENSSH PRIVATE KEY-----\n${rand(280, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/').match(/.{1,70}/g)!.join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`);
    }
    this.reload();
    return out;
  }

  /** Removes deployed decoy files and marks every canary retired. */
  retire() {
    for (const c of this.list()) {
      if (c.status !== 'deployed') continue;
      if (c.kind !== 'cloud_key' && c.kind !== 'url') rmSync(c.location, { force: true });
    }
    this.store.db.prepare(`UPDATE canaries SET status = 'retired' WHERE status = 'deployed'`).run();
    this.reload();
  }

  isCanaryPath(path: string) { return this.byMatch.has(norm(path)); }

  /**
   * Does this event touch a canary? `keyLabels` are the `canary_key:<sha256>` labels the engine computed on the raw
   * payload before redaction (the key value itself is redacted and never stored).
   */
  match(e: AgentEvent, indexers: string[]): { canary: Canary; trigger: 'file_read' | 'key_use' | 'dns' | 'url'; actor: CanaryActor } | null {
    if (!this.byMatch.size) return null;
    const p = e.payload as Record<string, any>;
    const actor = actorOf(e, indexers);
    for (const l of e.security_labels) {
      if (!l.startsWith('canary_key:')) continue;
      const frag = l.slice('canary_key:'.length);
      const c = frag.length >= 32 ? [...this.byMatch.values()].find((x) => x.kind === 'cloud_key' && x.match.startsWith(frag)) : undefined;
      if (c) return { canary: c, trigger: 'key_use', actor };
    }
    if (typeof p.path === 'string') {
      const c = this.byMatch.get(norm(p.path));
      if (c) return { canary: c, trigger: 'file_read', actor };
    }
    const host = String(p.host ?? (typeof p.url === 'string' ? safeHost(p.url) : '') ?? '').toLowerCase();
    if (host && this.byMatch.get(host)?.kind === 'url') return { canary: this.byMatch.get(host)!, trigger: e.event_type === 'network_connection_metadata' && !p.url ? 'dns' : 'url', actor };
    const text = [p.command, typeof p.arguments === 'string' ? p.arguments : p.arguments ? JSON.stringify(p.arguments) : null, p.pattern].filter((x) => typeof x === 'string').join(' ').toLowerCase();
    if (text) {
      for (const [name, c] of this.names) if (text.includes(name)) return { canary: c, trigger: 'file_read', actor };
      for (const [m, c] of this.byMatch) if (c.kind === 'url' && text.includes(m)) return { canary: c, trigger: 'url', actor };
    }
    return null;
  }

  markTriggered(id: string, ts: number) {
    this.store.db.prepare('UPDATE canaries SET triggered_at = ? WHERE canary_id = ?').run(ts, id);
  }

  byFingerprint(keySha256: string) { return this.byMatch.get(keySha256) ?? null; }
  byId(id: string) { return this.list().find((c) => c.canary_id === id) ?? null; }
}

function safeHost(u: string) { try { return new URL(u).hostname; } catch { return ''; } }

/** Indexers and backup agents are ignored; process-level reads without an agent are a curious human. */
export function actorOf(e: AgentEvent, indexers: string[]): CanaryActor {
  const p = e.payload as Record<string, any>;
  const proc = String(p.process_name ?? p.executable ?? '').split(/[\\/]/).pop()?.toLowerCase().replace(/\.exe$/, '') ?? '';
  if (proc && indexers.map((i) => i.toLowerCase()).includes(proc)) return 'indexer';
  if ((e.source === 'process' || e.source === 'filesystem') && (e.agent_type === 'unknown' || e.agent_type === 'human')) return 'human';
  return 'agent';
}

/** Callback from the canary service: HMAC-SHA256 (hex) over `${ts}.${body}`, within 300 s. */
export function verifyCallback(secret: Buffer, ts: string, body: string, signature: string, now = Date.now()): boolean {
  const t = Number(ts);
  if (!Number.isFinite(t) || Math.abs(now - t * 1000) > 300_000) return false;
  const want = createHmac('sha256', secret).update(`${ts}.${body}`).digest();
  const got = Buffer.from(signature, 'hex');
  return got.length === want.length && timingSafeEqual(got, want);
}
