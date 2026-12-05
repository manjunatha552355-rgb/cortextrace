// REST-level fuzzing of the local API (item 33). `npm test` runs a short, seeded, deterministic pass; the nightly workflow
// (.github/workflows/fuzz-nightly.yml) runs the same harness for an hour with a fresh seed (FUZZ_SEED, FUZZ_DURATION_S).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withEngine } from './helpers.ts';
import { fuzzRest, OPERATIONS, makeRng } from './fuzz-rest.ts';

const seed = Number(process.env.FUZZ_SEED ?? 0x5eed1234);
const durationMs = process.env.FUZZ_DURATION_S ? Number(process.env.FUZZ_DURATION_S) * 1000 : undefined;
const crashDir = process.env.FUZZ_CRASH_DIR ?? null;
const only = process.env.FUZZ_TARGET;

test('fuzz: REST API (schema-driven, local API in-process) refuses or answers every request without a 5xx, leak or bypass', { skip: only && only !== 'REST API' ? `FUZZ_TARGET=${only}` : false }, async () => {
  await withEngine(async (e) => {
    const stats = await fuzzRest(e, { seed, durationMs, iterations: durationMs ? undefined : Number(process.env.FUZZ_REST_ITERATIONS ?? 600), crashDir });
    assert.ok(stats.requests >= (durationMs ? 1 : 600));
    assert.ok(Object.keys(stats.byStatus).some((s) => s.startsWith('2')), 'some generated requests are valid and accepted');
    assert.ok(Object.keys(stats.byStatus).some((s) => s.startsWith('4')), 'mutated requests are refused');
    console.log(`REST fuzz: ${stats.requests} requests over ${stats.operations} operations, seed ${seed}, statuses ${JSON.stringify(stats.byStatus)}`);
  });
});

test('fuzz: REST harness covers every operation of the served OpenAPI document and is deterministic for a seed', () => {
  assert.ok(OPERATIONS.length >= 15, `${OPERATIONS.length} operations`);
  assert.ok(OPERATIONS.some((o) => o.method === 'POST' && o.body), 'POST bodies are generated from schemas');
  const a = makeRng(7), b = makeRng(7);
  assert.deepEqual(Array.from({ length: 5 }, () => a.int(1000)), Array.from({ length: 5 }, () => b.int(1000)));
});
