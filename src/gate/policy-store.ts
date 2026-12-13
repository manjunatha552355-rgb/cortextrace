import type { Store } from '../storage/db.ts';
import { parsePolicies, shadowed, yamlSha256, restrictiveness, type GatePolicy } from './policy.ts';

type Row = Record<string, any>;

export interface PolicySummary {
  policy_id: string; name: string; version: number; mode: string; decision: string; priority: number;
  updated_at: number; updated_by: string; deleted: boolean; integrity_ok: boolean;
}
export interface PolicyVersion { policy_id: string; version: number; yaml: string; sha256: string; mode: string; change_comment: string; author: string; created_at: number }

/**
 * Gate policies live in SQLite as immutable versions (item 2, D5). Only the database is loaded: files in policy.dir are
 * authored and linted there, then applied through the UI or `cortextrace policy apply`.
 * Each version's YAML is checked against its stored SHA-256 before use; a version that fails the check (edited in the
 * database) is never loaded, and the last good version keeps applying.
 */
export class PolicyStore {
  private store: Store;
  private active: GatePolicy[] = [];
  integrityProblems: string[] = [];
  /** managed devices (item 2): only versions that came in a signed fleet bundle are loaded */
  requireSigned = false;
  /** policies left out for that reason */
  unsigned: string[] = [];
  onIntegrityProblem: ((msg: string) => void) | null = null;

  constructor(store: Store) {
    this.store = store;
    this.reload();
  }

  policies(): GatePolicy[] { return this.active; }

  reload() {
    const out: GatePolicy[] = [];
    const problems: string[] = [];
    const heads = this.store.db.prepare('SELECT * FROM gate_policies WHERE deleted = 0').all() as Row[];
    this.unsigned = [];
    for (const h of heads) {
      // Newest version that passes its integrity check: an invalid or tampered version never replaces the last good one.
      const versions = this.store.db.prepare('SELECT * FROM gate_policy_versions WHERE policy_id = ? AND version <= ? ORDER BY version DESC').all(h.policy_id, h.current_version) as Row[];
      if (this.requireSigned && !versions[0]?.signature) { this.unsigned.push(h.policy_id); continue; }
      for (const v of versions) {
        if (yamlSha256(v.yaml) !== v.sha256) { problems.push(`${h.policy_id} v${v.version}: stored YAML does not match its SHA-256 (modified outside Cortextrace); not loaded`); continue; }
        const parsed = parsePolicies(v.yaml);
        if (parsed.errors.length || parsed.policies.length !== 1) { problems.push(`${h.policy_id} v${v.version}: no longer valid (${parsed.errors[0] ?? 'expected one document'}); not loaded`); continue; }
        out.push(parsed.policies[0]!);
        break;
      }
    }
    this.active = out;
    const fresh = problems.filter((p) => !this.integrityProblems.includes(p));
    this.integrityProblems = problems;
    for (const p of fresh) this.onIntegrityProblem?.(p);
  }

  list(): PolicySummary[] {
    const heads = this.store.db.prepare('SELECT * FROM gate_policies ORDER BY policy_id').all() as Row[];
    return heads.map((h) => {
      const v = this.version(h.policy_id, h.current_version)!;
      const p = parsePolicies(v.yaml).policies[0];
      return {
        policy_id: h.policy_id, name: h.name, version: h.current_version, mode: v.mode, decision: p?.spec.decision ?? '?', priority: p?.spec.priority ?? 0,
        updated_at: h.updated_at, updated_by: h.updated_by, deleted: !!h.deleted, integrity_ok: yamlSha256(v.yaml) === v.sha256,
      };
    });
  }

  version(id: string, version?: number): PolicyVersion | null {
    const r = (version == null
      ? this.store.db.prepare('SELECT v.* FROM gate_policy_versions v JOIN gate_policies h ON h.policy_id = v.policy_id AND h.current_version = v.version WHERE v.policy_id = ?').get(id)
      : this.store.db.prepare('SELECT * FROM gate_policy_versions WHERE policy_id = ? AND version = ?').get(id, version)) as Row | undefined;
    return (r as PolicyVersion | undefined) ?? null;
  }

  versions(id: string): PolicyVersion[] {
    return this.store.db.prepare('SELECT * FROM gate_policy_versions WHERE policy_id = ? ORDER BY version DESC').all(id) as unknown as PolicyVersion[];
  }

  current(id: string): GatePolicy | null {
    const v = this.version(id);
    return v ? parsePolicies(v.yaml).policies[0] ?? null : null;
  }

  /** Lint plus the shadowing check against the policies that would be active afterwards. */
  lint(yamlText: string) {
    const r = parsePolicies(yamlText);
    if (!r.errors.length) {
      const ids = new Set(r.policies.map((p) => p.metadata.id));
      const after = [...this.active.filter((p) => !ids.has(p.metadata.id)), ...r.policies];
      r.warnings.push(...shadowed(after).filter((w) => r.policies.some((p) => w.startsWith(`${p.metadata.id} `) || w.includes(` ${p.metadata.id} `))));
    }
    return r;
  }

  /** What makes a change weaken protection: disabling or demoting an enforce policy, or a less restrictive decision. */
  weakenings(next: GatePolicy): string[] {
    const prev = this.current(next.metadata.id);
    const w: string[] = [];
    // A new enforced allow that could outrank an enforced deny/approval neutralises it (red-team RT-POL-06).
    if (!prev) {
      if (next.spec.mode === 'enforce' && next.spec.decision === 'allow'
        && this.active.some((p) => p.spec.mode === 'enforce' && p.spec.decision !== 'allow' && p.spec.priority <= next.spec.priority)) w.push(`add enforced allow policy ${next.metadata.id} that outranks a protective policy`);
      return w;
    }
    // Narrowing or de-prioritising an enforced protective policy is as weakening as demoting it.
    if (prev.spec.mode === 'enforce' && next.spec.mode === 'enforce' && prev.spec.decision !== 'allow') {
      const shape = (p: GatePolicy) => JSON.stringify([p.spec.scope, p.spec.match, p.spec.conditions]);
      if (next.spec.priority < prev.spec.priority) w.push(`lower the priority of policy ${next.metadata.id}`);
      if (shape(next) !== shape(prev)) w.push(`change what policy ${next.metadata.id} matches`);
    }
    if (prev.spec.mode === 'enforce' && next.spec.mode !== 'enforce') w.push(`take policy ${next.metadata.id} out of enforce mode`);
    if (prev.spec.mode === 'enforce' && restrictiveness(next.spec.decision) < restrictiveness(prev.spec.decision)) w.push(`relax policy ${next.metadata.id} from ${prev.spec.decision} to ${next.spec.decision}`);
    return w;
  }

  /** Stores each document as a new version. Caller has linted, checked weakenings and will audit. */
  save(policies: GatePolicy[], yamlFor: (p: GatePolicy) => string, comment: string, author: string, signature: string | null = null): { policy_id: string; version: number }[] {
    const now = Date.now();
    const out: { policy_id: string; version: number }[] = [];
    this.store.tx(() => {
      for (const p of policies) {
        const id = p.metadata.id;
        const head = this.store.db.prepare('SELECT * FROM gate_policies WHERE policy_id = ?').get(id) as Row | undefined;
        const max = Number((this.store.db.prepare('SELECT MAX(version) v FROM gate_policy_versions WHERE policy_id = ?').get(id) as Row).v ?? 0);
        const version = max + 1;
        const text = yamlFor(p);
        this.store.db.prepare('INSERT INTO gate_policy_versions (policy_id,version,yaml,sha256,mode,change_comment,author,created_at,signature) VALUES (?,?,?,?,?,?,?,?,?)')
          .run(id, version, text, yamlSha256(text), p.spec.mode, comment, author, now, signature);
        if (head) this.store.db.prepare('UPDATE gate_policies SET name = ?, current_version = ?, deleted = 0, updated_at = ?, updated_by = ? WHERE policy_id = ?').run(p.metadata.name, version, now, author, id);
        else this.store.db.prepare('INSERT INTO gate_policies (policy_id,name,current_version,deleted,created_at,updated_at,updated_by) VALUES (?,?,?,0,?,?,?)').run(id, p.metadata.name, version, now, now, author);
        out.push({ policy_id: id, version });
      }
    });
    this.reload();
    return out;
  }

  remove(id: string, author: string) {
    this.store.db.prepare('UPDATE gate_policies SET deleted = 1, updated_at = ?, updated_by = ? WHERE policy_id = ?').run(Date.now(), author, id);
    this.reload();
  }
}
