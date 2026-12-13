// Pure rules for bulk approval decisions (items 3 and 56). Kept free of React so unit tests can run it.
import type { Severity } from '../../core/schema.ts';
import { SEVERITY } from './tokens.ts';

export interface BulkCandidate { status: string; severity: Severity; kind: string; target: string; agent_type: string; same_key?: string }
export type BulkBlock = 'inbox.bulk.blocked_risk' | 'inbox.bulk.blocked_mixed' | 'inbox.bulk.blocked_pending' | 'inbox.bulk.blocked_few';

/**
 * Bulk decisions are allowed only for 2+ pending cards that are identical requests and low risk (LOW or INFO).
 * A MEDIUM, HIGH or CRITICAL card blocks the whole selection. The engine (gate.respondBulk) enforces the same rules.
 * Returns null when allowed, else the string key explaining why not.
 */
export const bulkBlocked = (sel: BulkCandidate[]): BulkBlock | null => {
  if (sel.some((i) => i.status !== 'pending')) return 'inbox.bulk.blocked_pending';
  if (sel.some((i) => SEVERITY[i.severity].rank >= 2)) return 'inbox.bulk.blocked_risk';
  const key = (i: BulkCandidate) => i.same_key ?? `${i.kind}|${i.target}|${i.agent_type}`;
  if (new Set(sel.map(key)).size > 1) return 'inbox.bulk.blocked_mixed';
  return sel.length < 2 ? 'inbox.bulk.blocked_few' : null;
};
