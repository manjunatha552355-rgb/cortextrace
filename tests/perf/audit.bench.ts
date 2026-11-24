// Audit verifier throughput. Item 28 acceptance: 100 million rows in under 10 minutes (>= 166,667 rows/s).
//   node tests/perf/audit.bench.ts [rows=200000]
import { join } from 'node:path';
import { Store } from '../../src/storage/db.ts';
import { AuditLog } from '../../src/storage/audit.ts';
import { tempDir } from '../helpers.ts';

const rows = Number(process.argv[2] ?? 200_000);
const t = tempDir('ct-audit-bench-');
const store = new Store(join(t.dir, 'bench.db'));
const audit = new AuditLog(store, join(t.dir, 'anchors.jsonl'));
const actor = { type: 'system' as const, id: 'bench', role: null, via: 'engine' };
let w = performance.now();
store.tx(() => { for (let i = 0; i < rows; i++) audit.append({ actor, action: 'config.changed', category: 'system', target: `key.${i % 50}`, before: { v: i }, after: { v: i + 1 }, reason: i % 10 ? null : 'bench' }); });
const writeS = (performance.now() - w) / 1000;
audit.anchor();
const v0 = performance.now();
const r = audit.verify();
const verifyS = (performance.now() - v0) / 1000;
const perSec = rows / verifyS;
console.log(JSON.stringify({
  rows, ok: r.ok, append_rows_per_s: Math.round(rows / writeS), verify_rows_per_s: Math.round(perSec),
  projected_100M_minutes: +((100_000_000 / perSec) / 60).toFixed(1), budget_minutes: 10,
}, null, 2));
store.close();
t.cleanup();
