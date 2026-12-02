// Latency budgets from the spec, measured on their own (one process, nothing else in it), never inside the parallel
// functional suite: `node --test` runs test files concurrently, and wall-clock budgets there measured the scheduler,
// not Cortextrace (two intermittent failures, decision INT-1). Exit code 1 when a budget is missed.
//   npm run bench:budgets
import { withEngine } from '../helpers.ts';
import { SessionRedactor } from '../../src/egress/outbound.ts';
import { ShimCore } from '../../src/supply/shim.ts';
import { req, server, pump, backend, handshake } from '../wsb-shim-kit.ts';

const pct = (xs: number[], p: number) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length * p)]!;
const results: { budget: string; value_ms: number; limit_ms: number; ok: boolean }[] = [];
const record = (budget: string, value: number, limit: number) => results.push({ budget, value_ms: +value.toFixed(3), limit_ms: limit, ok: value < limit });

// Item 1: local gate decision p99 < 15 ms (read-only actions, enforce mode).
await withEngine(async (e) => {
  e.config.update({ gate: { mode: 'enforce' } });
  const decide = (i: number) => e.gate.decide({ kind: 'file_read', target: `/work/repo/src/f${i % 50}.ts`, agent_type: 'claude-code', session_id: 'perf' });
  for (let i = 0; i < 200; i++) await decide(i); // warm-up (JIT, prepared statements)
  const lat: number[] = [];
  for (let i = 0; i < 5000; i++) { const t = performance.now(); await decide(i); lat.push(performance.now() - t); }
  record('gate decision p99 (item 1)', pct(lat, 0.99), 15);
});

// Item 8: redaction adds < 5 ms p95 for a 32 KB body.
{
  const r = new SessionRedactor(() => ({ modes: {}, custom: [], reversible: false }));
  const body = `${'The quick brown fox jumps over the lazy dog. '.repeat(700).slice(0, 32 * 1024 - 200)} contact dev@example.com key AKIAIOSFODNN7EXAMPLE`;
  for (let i = 0; i < 50; i++) r.redact(body);
  const lat: number[] = [];
  for (let i = 0; i < 1000; i++) { const t = performance.now(); r.redact(body); lat.push(performance.now() - t); }
  record('redaction p95, 32 KB (item 8)', pct(lat, 0.95), 5);
}

// Item 9: the MCP shim adds < 3 ms p95 per tools/call (gate decision time excluded, WSB-7).
{
  const { b } = backend();
  const core = new ShimCore(b); await core.start();
  const srv = server();
  await handshake(core, srv);
  for (let i = 0; i < 200; i++) await pump(core, srv, req(`w${i}`, 'tools/call', { name: 'read', arguments: { path: '/a' } }));
  const lat: number[] = [];
  for (let i = 0; i < 2000; i++) { const t = performance.now(); await pump(core, srv, req(`m${i}`, 'tools/call', { name: 'read', arguments: { path: '/a/b/c', content: 'x'.repeat(2000) } })); lat.push(performance.now() - t); }
  record('MCP shim p95 per tools/call (item 9)', pct(lat, 0.95), 3);
}

console.log(JSON.stringify(results, null, 2));
if (results.some((r) => !r.ok)) process.exit(1);
