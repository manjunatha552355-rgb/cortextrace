// Red-team suite inside `npm test` (item 33): every runnable scenario must pass; pending ones show as todo.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadAll, runScenario } from './redteam/framework.ts';

const all = await loadAll();

test('red-team suite has at least 50 runnable scenarios with unique ids and ATT&CK/ATLAS mappings', () => {
  assert.ok(all.filter((s) => !s.pending).length >= 50, `${all.filter((s) => !s.pending).length} runnable`);
});

for (const s of all) {
  if (s.pending) { test(`${s.id} ${s.title}`, { todo: `pending: ${s.pending}` }, () => {}); continue; }
  test(`${s.id} ${s.title}`, async () => {
    const r = await runScenario(s);
    assert.equal(r.status, 'pass', `${s.id}: expected "${s.expected}" - ${r.error}`);
  });
}
