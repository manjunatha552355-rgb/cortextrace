// Fleet ingest benchmark. Usage: node tests/perf/fleet-ingest.bench.ts [batches] [events_per_batch]
// Drives FleetApp.handle (auth + validation + dedupe + insert) on PGlite (single connection, WASM). This measures the
// server pipeline's CPU cost per event on ONE node with the slowest possible database; the 50,000 events/s per 3-node
// cluster budget is a real-Postgres/ClickHouse run (docs/V2_MANUAL_CHECKS.md). Prints events/s and a projection.
import { gzipSync } from 'node:zlib';
import { makeEvent } from '../../src/core/schema.ts';
import { fixture } from '../wsc-fixture.ts';

const batches = Number(process.argv[2] ?? 20);
const per = Number(process.argv[3] ?? 1000);
const fx = await fixture();
try {
  const dev = await fx.device(fx.tenants.a);
  const mk = (seq: number) => {
    const events = Array.from({ length: per }, () => makeEvent({ event_type: 'agent_started', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's', severity: 'INFO', payload: {} } as never));
    const id = `bench${String(seq).padStart(12, '0')}xxxxxxxx`;
    return { id, body: gzipSync(JSON.stringify({ batch_id: id, device_seq: seq, events })) };
  };
  const pre = Array.from({ length: batches }, (_, i) => mk(i + 1));
  const t = performance.now();
  for (const b of pre) {
    const r = await fx.api('POST', '/v2/ingest/events', { device: dev, body: b.body, idem: b.id, headers: { 'content-encoding': 'gzip', 'content-type': 'application/json' } });
    if (r.status !== 200) throw new Error(`ingest failed ${r.status} ${JSON.stringify(r.body)}`);
  }
  const s = (performance.now() - t) / 1000;
  const total = batches * per;
  console.log(JSON.stringify({ events: total, seconds: +s.toFixed(2), events_per_s_one_node_pglite: Math.round(total / s), note: 'single-connection WASM Postgres; real Postgres with a pool scales with connections' }));
} finally { await fx.close(); }
