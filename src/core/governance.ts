import type { Config, ChangeContext } from './config.ts';
import type { AuditInput } from './schema.ts';

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Changed leaves between two configs as { "a.b": { before, after } }. Arrays count as leaves. */
export function configDiff(a: unknown, b: unknown, prefix = '', out: Record<string, { before: unknown; after: unknown }> = {}) {
  if (isObj(a) && isObj(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) configDiff(a[k], b[k], prefix ? `${prefix}.${k}` : k, out);
  } else if (JSON.stringify(a) !== JSON.stringify(b)) {
    out[prefix] = { before: a, after: b };
  }
  return out;
}

/** Maps one applied config change to its audit entry (items 28 and 80). */
export function configAuditEntry(before: Config, after: Config, ctx: ChangeContext, weakenings: string[]): AuditInput {
  const diff = configDiff(before, after);
  const paths = Object.keys(diff);
  const pick = (side: 'before' | 'after') => Object.fromEntries(paths.map((p) => [p, diff[p]![side]]));
  let action = 'config.changed';
  let category: AuditInput['category'] = 'system';
  if (!before.monitoring.paused && after.monitoring.paused) { action = 'protection.disabled'; category = 'protection'; }
  else if (weakenings.length) { action = 'config.weakened'; category = 'protection'; }
  else if (before.monitoring.paused && !after.monitoring.paused) { action = 'protection.restored'; category = 'protection'; }
  else if (paths.some((p) => p === 'policies' || p.startsWith('policies.'))) { action = 'policy.changed'; category = 'policy'; }
  else if (paths.some((p) => p.startsWith('privacy.'))) { action = 'privacy.changed'; category = 'data_lifecycle'; }
  return {
    actor: ctx.actor, action, category, target: paths.slice(0, 20).join(', ').slice(0, 500) || 'config',
    subject: null, before: pick('before'), after: { ...pick('after'), ...(weakenings.length ? { weakens: weakenings } : {}) },
    reason: ctx.reason ?? null,
  };
}
