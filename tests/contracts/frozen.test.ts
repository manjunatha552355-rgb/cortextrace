import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { z } from 'zod';
import { FROZEN_SCHEMAS } from '../../src/contracts/index.ts';
import { canonical } from '../../src/storage/audit.ts';

// Freeze guard: a digest of every contract schema's JSON Schema is pinned in pins.json. Any change to a frozen schema
// fails here. To change one on purpose: log a decision in docs/V2_DECISIONS.md (Contracts), update the affected
// workstreams, then run `UPDATE_CONTRACT_PINS=1 npm test` and commit pins.json with the decision id in the message.
const PINS = new URL('./pins.json', import.meta.url);

const digest = (s: z.ZodType) => createHash('sha256').update(canonical(z.toJSONSchema(s, { io: 'input', unrepresentable: 'any' }))).digest('hex').slice(0, 16);

test('contracts: frozen schemas match their pinned digests', () => {
  const now = Object.fromEntries(Object.entries(FROZEN_SCHEMAS).map(([k, s]) => [k, digest(s)]).sort(([a], [b]) => String(a).localeCompare(String(b))));
  if (process.env.UPDATE_CONTRACT_PINS === '1') {
    writeFileSync(PINS, `${JSON.stringify(now, null, 2)}\n`);
    return;
  }
  assert.ok(existsSync(PINS), 'tests/contracts/pins.json is missing');
  const pinned = JSON.parse(readFileSync(PINS, 'utf8')) as Record<string, string>;
  const changed = Object.keys({ ...now, ...pinned }).filter((k) => now[k] !== pinned[k]);
  assert.deepEqual(changed, [], `frozen contract changed: ${changed.join(', ')}. Log a decision (docs/V2_DECISIONS.md, Contracts) and re-pin with UPDATE_CONTRACT_PINS=1`);
});
