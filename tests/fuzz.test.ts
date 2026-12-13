// Seeded fuzzing of the untrusted-input parsers (item 33): hook payloads, OTLP, policy YAML, config patches, sensor frames.
// Property: never throws an unexpected error, finishes fast, and never pollutes Object.prototype. Deterministic (fixed seed).
// `npm test` runs 1,500 iterations per target. The nightly workflow (.github/workflows/fuzz-nightly.yml) runs one target per job for an
// hour: FUZZ_TARGET (exact target name), FUZZ_SEED (fresh each night, printed), FUZZ_DURATION_S, FUZZ_CRASH_DIR (the failing input is saved).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { normalizeClaudeStyle } from '../src/adapters/builtin.ts';
import { normalizeOtlpLogs, normalizeOtlpTraces, normalizeOtlpMetrics } from '../src/adapters/otlp.ts';
import { parsePolicies } from '../src/gate/policy.ts';
import { configSchema, deepMerge } from '../src/core/config.ts';
import { redactValue } from '../src/core/redact.ts';
import { splitFrames } from '../src/contracts/sensor.ts';

const SEED = Number(process.env.FUZZ_SEED ?? 0x5eed1234);
let seed = SEED;
const rnd = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32);
const pick = <T,>(a: T[]): T => a[Math.floor(rnd() * a.length)]!;
const STRS = ['', 'x', 'rm -rf /', '\u0000', '\ud800', '__proto__', 'constructor', 'a'.repeat(5000), '${x}', '../../etc/passwd', '1e999', '-1', 'true'];
const KEYS = ['tool_name', 'tool_input', 'command', 'session_id', 'tool_use_id', 'cwd', 'file_path', 'attributes', 'resourceLogs', 'scopeLogs', 'logRecords', 'key', 'value', 'values', 'stringValue', 'arrayValue', 'kvlistValue', '__proto__', 'constructor', 'prompt', 'hook_event_name'];

function junk(depth = 0): unknown {
  const r = rnd();
  if (depth > 5 || r < 0.35) return pick<unknown>([...STRS, 0, -1, 1.5, NaN, Infinity, null, undefined, true, false, 2 ** 53, [] , {}]);
  if (r < 0.6) return Array.from({ length: Math.floor(rnd() * 4) }, () => junk(depth + 1));
  const o: Record<string, unknown> = {};
  for (let i = Math.floor(rnd() * 5); i >= 0; i--) Object.defineProperty(o, pick(KEYS), { value: junk(depth + 1), enumerable: true, configurable: true, writable: true });
  return o;
}

const N = 1500;
const DURATION_MS = process.env.FUZZ_DURATION_S ? Number(process.env.FUZZ_DURATION_S) * 1000 : 0;
function fuzz(name: string, fn: (x: unknown) => void) {
  const only = process.env.FUZZ_TARGET;
  test(`fuzz: ${name} never throws unexpectedly and stays fast`, { skip: only && only !== name ? `FUZZ_TARGET=${only}` : false }, () => {
    const t0 = performance.now(), cpu0 = process.cpuUsage();
    const deadline = Date.now() + DURATION_MS;
    let i = 0;
    for (; DURATION_MS ? Date.now() < deadline : i < N; i++) {
      const x = junk();
      const t1 = performance.now();
      try { fn(x); } catch (e) {
        const input = JSON.stringify(x)?.slice(0, 2000);
        if (process.env.FUZZ_CRASH_DIR) { mkdirSync(process.env.FUZZ_CRASH_DIR, { recursive: true }); writeFileSync(join(process.env.FUZZ_CRASH_DIR, `${name.replace(/\W+/g, '-')}-${SEED}-${i}.json`), JSON.stringify({ target: name, seed: SEED, iteration: i, error: (e as Error).message, input })); }
        assert.fail(`${name} threw on ${input?.slice(0, 300)}: ${(e as Error).message} (seed ${SEED}, iteration ${i})`);
      }
      // the long run also catches a single input that hangs (catastrophic regex backtracking)
      if (DURATION_MS) assert.ok(performance.now() - t1 < 2000, `${name}: one input took ${Math.round(performance.now() - t1)} ms (seed ${SEED}, iteration ${i}): ${JSON.stringify(x)?.slice(0, 300)}`);
    }
    if (DURATION_MS) console.log(`fuzz ${name}: ${i} inputs in ${Math.round((performance.now() - t0) / 1000)} s, seed ${SEED}`);
    // what the parser costs, not what other programs on the machine cost it
    else { const c = process.cpuUsage(cpu0); assert.ok((c.user + c.system) / 1000 < 10_000, `bounded time: ${Math.round((c.user + c.system) / 1000)} ms of CPU`); }
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
  });
}

fuzz('hook payload normaliser', (x) => { for (const ev of ['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart', 'nope']) normalizeClaudeStyle(ev, (x && typeof x === 'object' ? x : {}) as Record<string, any>); });
fuzz('OTLP normalisers', (x) => { normalizeOtlpLogs(x); normalizeOtlpTraces(x); normalizeOtlpMetrics(x); });
fuzz('OTLP normalisers, well-formed envelope', (x) => {
  normalizeOtlpLogs({ resourceLogs: [{ resource: { attributes: x }, scopeLogs: [{ logRecords: [{ attributes: x, body: x }, x] }] }] });
  normalizeOtlpTraces({ resourceSpans: [{ scopeSpans: [{ spans: [x, { attributes: x, name: x }] }] }] });
  normalizeOtlpMetrics({ resourceMetrics: [{ scopeMetrics: [{ metrics: [x, { name: x, sum: { dataPoints: x } }] }] }] });
});
fuzz('policy YAML parser', () => {
  const frags = ['apiVersion: cortextrace.io/v2', 'kind: Policy', 'metadata: {id: a, name: a}', 'spec: {mode: enforce, decision: deny}', '&a [x]', '*a', '---', '!!js/function "x"', '{{', '\t', pick(STRS), 'spec: ' + JSON.stringify(junk())];
  const text = Array.from({ length: 1 + Math.floor(rnd() * 8) }, () => pick(frags)).join('\n');
  const r = parsePolicies(text);
  assert.ok(Array.isArray(r.errors) && Array.isArray(r.policies));
});
fuzz('config schema and deepMerge', (x) => {
  configSchema.safeParse(x);
  const m = deepMerge({}, (x && typeof x === 'object' ? x : {}) as Record<string, unknown>);
  configSchema.safeParse(m);
});
fuzz('redaction', (x) => { redactValue(x, new Set()); });
fuzz('sensor frame splitter', (x) => { try { splitFrames(Buffer.from(typeof x === 'string' ? x : JSON.stringify(x) ?? '')); } catch (e) { if (!/exceeds/.test((e as Error).message)) throw e; } }); // an oversized length prefix is refused by design
