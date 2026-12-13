// Item 24: rule catalogue (built-in, Sigma-imported, custom), Sigma import/export and the ATT&CK/ATLAS coverage matrix.
// Imported rules run through compiled closures (sigma.ts): no code execution, RE2-subset regexes only.
import type { DatabaseSync } from 'node:sqlite';
import type { AgentEvent } from '../core/schema.ts';
import { RULES } from '../detection/rules.ts';
import { RULE_TAGS, TECHNIQUES } from '../detection/mitre.ts';
import type { DetectorExtension } from '../detection/detector.ts';
import { importSigma, ruleToSigma, type CompiledSigma } from './sigma.ts';

const MAX_RULES = 2000;

export interface RuleView {
  rule_id: string; source: 'builtin' | 'sigma' | 'custom' | 'marketplace'; title: string; severity: string; attack_ids: string[]; atlas_ids: string[]; owasp_ids: string[];
  status: 'enabled' | 'disabled' | 'needs_mapping'; version: number; hits_7d: number; problems: string[]; description: string; updated_at: number | null;
}

export interface RulesHost { db: () => DatabaseSync; disabledBuiltins: () => string[]; now: () => number }

export class RuleManager {
  private h: RulesHost;
  private compiled = new Map<string, CompiledSigma>();
  constructor(h: RulesHost) { this.h = h; this.reload(); }

  /** Detector extension: evaluates every enabled imported rule. A failing rule never breaks detection. */
  readonly extension: DetectorExtension = (e: AgentEvent, push) => {
    for (const r of this.compiled.values()) {
      let hit = false;
      try { hit = r.match(e); } catch { hit = false; }
      if (!hit) continue;
      push({
        rule_id: `sigma.${r.id}`, rule_name: r.title, severity: r.level, dimension: 'policy', classification: r.level === 'INFO' || r.level === 'LOW' ? 'observation' : 'suspicious_indicator',
        reason: r.description || `Matched imported Sigma rule "${r.title}"`, recommended_action: 'Review the matching event and the rule logic on the Rules screen.',
        attack: [...r.attack, ...r.atlas], evidence: [`sigma:${r.id}`],
      });
    }
  };

  reload() {
    this.compiled.clear();
    for (const r of this.h.db().prepare(`SELECT rule_id, yaml, field_map FROM wse_rules WHERE status = 'enabled'`).all() as { rule_id: string; yaml: string; field_map: string }[]) {
      const res = importSigma(r.yaml, JSON.parse(r.field_map));
      if (res.rule && !res.problems.length && !res.unmapped_fields.length) this.compiled.set(r.rule_id, res.rule);
    }
  }

  private hits(): Map<string, number> {
    const m = new Map<string, number>();
    for (const r of this.h.db().prepare('SELECT rule_id, COUNT(*) n FROM detections WHERE ts >= ? GROUP BY rule_id').all(this.h.now() - 7 * 86400_000) as { rule_id: string; n: number }[]) m.set(r.rule_id, Number(r.n));
    return m;
  }

  list(): RuleView[] {
    const hits = this.hits();
    const off = new Set(this.h.disabledBuiltins());
    const builtin: RuleView[] = RULES.map((r) => {
      const t = RULE_TAGS[r.id] ?? { attack: [], atlas: [], owasp: [] };
      return { rule_id: r.id, source: 'builtin', title: r.name, severity: r.severity, attack_ids: t.attack, atlas_ids: t.atlas, owasp_ids: t.owasp, status: off.has(r.id) ? 'disabled' : 'enabled', version: 1, hits_7d: hits.get(r.id) ?? 0, problems: [], description: r.description, updated_at: null };
    });
    const imported = (this.h.db().prepare('SELECT * FROM wse_rules ORDER BY created_at').all() as any[]).map((r): RuleView => ({
      rule_id: r.rule_id, source: r.source, title: r.title, severity: r.level, attack_ids: JSON.parse(r.attack_ids), atlas_ids: JSON.parse(r.atlas_ids), owasp_ids: JSON.parse(r.owasp_ids),
      status: r.status, version: r.version, hits_7d: hits.get(`sigma.${r.rule_id}`) ?? 0, problems: JSON.parse(r.problems), description: '', updated_at: r.updated_at,
    }));
    return [...builtin, ...imported];
  }

  /** Detail for the rule screen: logic as Sigma, the embedded examples (built-ins) and the tags. */
  detail(id: string) {
    const b = RULES.find((r) => r.id === id);
    if (b) return { ...this.list().find((r) => r.rule_id === id)!, sigma: ruleToSigma(b), examples: b.examples, history: [] };
    const row = this.h.db().prepare('SELECT * FROM wse_rules WHERE rule_id = ?').get(id) as any;
    if (!row) return null;
    return { ...this.list().find((r) => r.rule_id === id)!, sigma: row.yaml as string, examples: { match: [], no_match: [] }, history: [{ version: row.version, at: row.updated_at, by: row.created_by }] };
  }

  sigmaFor(id: string): string | null {
    const b = RULES.find((r) => r.id === id);
    if (b) return ruleToSigma(b);
    return (this.h.db().prepare('SELECT yaml FROM wse_rules WHERE rule_id = ?').get(id) as { yaml: string } | undefined)?.yaml ?? null;
  }

  /** Imports one Sigma rule. Unsupported modifiers reject it (reported); unknown fields import it disabled with a mapping prompt. */
  import(yaml: string, actor: string, fieldMap: Record<string, string> = {}) {
    const res = importSigma(yaml, fieldMap);
    if (!res.rule) return { ok: false as const, rule_id: null, status: 'rejected' as const, problems: res.problems, unmapped_fields: res.unmapped_fields };
    if (res.problems.length) return { ok: false as const, rule_id: res.rule.id, status: 'rejected' as const, problems: res.problems, unmapped_fields: res.unmapped_fields };
    const n = Number((this.h.db().prepare('SELECT COUNT(*) n FROM wse_rules').get() as { n: number }).n);
    const existing = this.h.db().prepare('SELECT version FROM wse_rules WHERE rule_id = ?').get(res.rule.id) as { version: number } | undefined;
    if (!existing && n >= MAX_RULES) return { ok: false as const, rule_id: null, status: 'rejected' as const, problems: [`at most ${MAX_RULES} imported rules`], unmapped_fields: [] };
    const status = res.unmapped_fields.length ? 'needs_mapping' : 'enabled';
    const r = res.rule; const now = this.h.now();
    this.h.db().prepare(`INSERT INTO wse_rules (rule_id,source,title,level,yaml,attack_ids,atlas_ids,owasp_ids,status,problems,field_map,version,created_at,updated_at,created_by)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(rule_id) DO UPDATE SET title=excluded.title, level=excluded.level, yaml=excluded.yaml, attack_ids=excluded.attack_ids, atlas_ids=excluded.atlas_ids,
      owasp_ids=excluded.owasp_ids, status=excluded.status, problems=excluded.problems, field_map=excluded.field_map, version=wse_rules.version+1, updated_at=excluded.updated_at`)
      .run(r.id, 'sigma', r.title, r.level, yaml, JSON.stringify(r.attack), JSON.stringify(r.atlas), JSON.stringify(r.owasp), status, JSON.stringify(res.unmapped_fields.map((f) => `field or logsource not mapped: ${f}`)), JSON.stringify(fieldMap), (existing?.version ?? 0) + 1, now, now, actor);
    this.reload();
    return { ok: true as const, rule_id: r.id, status, problems: [] as string[], unmapped_fields: res.unmapped_fields };
  }

  /** enable/disable an imported rule; a rule that still has unmapped fields cannot be enabled. */
  setEnabled(id: string, enabled: boolean): boolean {
    const row = this.h.db().prepare('SELECT status FROM wse_rules WHERE rule_id = ?').get(id) as { status: string } | undefined;
    if (!row) return false;
    if (enabled && row.status === 'needs_mapping') throw new Error('this rule has fields Cortextrace does not know; supply a field mapping first');
    this.h.db().prepare('UPDATE wse_rules SET status = ?, updated_at = ? WHERE rule_id = ?').run(enabled ? 'enabled' : 'disabled', this.h.now(), id);
    this.reload();
    return true;
  }

  remove(id: string): boolean {
    const r = this.h.db().prepare('DELETE FROM wse_rules WHERE rule_id = ?').run(id);
    this.reload();
    return Number(r.changes) > 0;
  }

  /** ATT&CK and ATLAS matrix: per technique, the rules that cover it and the hits in the last 7 days. */
  coverage() {
    const hits = this.hits();
    const by = new Map<string, { rules: string[]; hits_7d: number }>();
    const add = (t: string, rule: string, h: number) => { const c = by.get(t) ?? { rules: [], hits_7d: 0 }; c.rules.push(rule); c.hits_7d += h; by.set(t, c); };
    for (const r of this.list()) {
      if (r.status !== 'enabled') continue;
      const h = hits.get(r.source === 'builtin' ? r.rule_id : `sigma.${r.rule_id}`) ?? 0;
      for (const t of [...r.attack_ids, ...r.atlas_ids]) add(t, r.rule_id, h);
    }
    const techniques = Object.entries(TECHNIQUES).map(([id, t]) => ({ id, name: t.name, tactic: t.tactic, rules: by.get(id)?.rules ?? [], hits_7d: by.get(id)?.hits_7d ?? 0, covered: by.has(id) }));
    const tactics = [...new Set(techniques.map((t) => t.tactic))];
    return { tactics: tactics.map((tactic) => ({ tactic, techniques: techniques.filter((t) => t.tactic === tactic) })), covered: techniques.filter((t) => t.covered).length, total: techniques.length };
  }
}

