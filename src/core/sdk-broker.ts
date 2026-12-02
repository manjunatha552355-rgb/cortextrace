// SDK-facing helpers (item 35): a minimal local secret broker and the untrusted-content scanner.
// The full vault broker (items 5, 6) belongs to WS-A; this one only serves values the user listed in config `secrets.refs`
// and fails closed for everything else. Values are never logged, audited or stored: only ref, purpose and lease id.
import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { RULES } from '../detection/rules.ts';
import { redactText } from './redact.ts';
import { HttpError, type Engine } from './engine.ts';

export const MAX_SCAN_CHARS = 256 * 1024;
const ref = z.string().min(1).max(120).regex(/^[A-Za-z0-9._\/-]+$/);

export const secretRequestSchema = z.strictObject({ ref, purpose: z.string().min(1).max(200), agent: z.string().max(80).optional() });
export const scanRequestSchema = z.strictObject({ text: z.string().max(MAX_SCAN_CHARS), source: z.string().min(1).max(200), agent: z.string().max(80).optional() });

const parse = <T>(s: z.ZodType<T>, body: unknown): T => {
  const r = s.safeParse(body);
  if (!r.success) throw new HttpError(422, r.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
  return r.data;
};
const sys = { type: 'system', id: 'sdk', role: null, via: 'api' } as const;

/** Issues a short-lived value for a ref the user mapped to an env var in config `secrets.refs` (`{"name": "env:VAR"}`). */
export function issueSecret(engine: Engine, body: unknown) {
  const req = parse(secretRequestSchema, body);
  const { refs, ttl_s } = engine.cfg().secrets;
  const audit = (action: string, after: Record<string, unknown>) =>
    engine.audit.append({ actor: sys, action, category: 'protection', target: req.ref, subject: req.agent ?? null, after: { purpose: redactText(req.purpose).text, ...after } });
  const src = Object.hasOwn(refs, req.ref) ? refs[req.ref]! : null;
  const value = src ? process.env[src.slice(4)] : undefined;
  if (!src || !value) {
    audit('secret.refused', { reason: src ? 'unavailable' : 'not_allowed' });
    throw new HttpError(src ? 404 : 403, src ? 'the secret is not available' : 'this secret is not exposed to agents (config secrets.refs)', src ? 'secret_unavailable' : 'secret_not_allowed');
  }
  const lease_id = randomUUID();
  audit('secret.issued', { lease_id, ttl_s });
  return { ref: req.ref, value, lease_id, ttl_s, expires_at: Date.now() + ttl_s * 1000 };
}

const injectionRules = RULES.filter((r) => r.id.startsWith('content.') && (r.field === 'output' || r.field === 'prompt'));

/** Tags content as untrusted and runs the content rules (prompt injection, hidden Unicode, exfiltration links) over it. Text is never stored. */
export function scanUntrusted(engine: Engine, body: unknown) {
  const req = parse(scanRequestSchema, body);
  const findings = injectionRules
    .filter((r) => r.pattern.test(req.text) && !(r.exclude && r.exclude.test(req.text)))
    .map((r) => ({ rule_id: r.id, name: r.name, severity: r.severity, confidence: r.confidence }));
  const high = findings.some((f) => f.severity === 'HIGH' || f.severity === 'CRITICAL');
  const verdict = findings.length === 0 ? 'clean' : high ? 'block' : 'suspicious';
  const sha256 = createHash('sha256').update(req.text).digest('hex');
  if (findings.length) {
    engine.audit.append({ actor: sys, action: 'untrusted.flagged', category: 'protection', target: req.source, subject: req.agent ?? null, after: { verdict, rules: findings.map((f) => f.rule_id), sha256, length: req.text.length } });
  }
  return { verdict, trust: 'untrusted' as const, source: req.source, findings, sha256, length: req.text.length };
}
