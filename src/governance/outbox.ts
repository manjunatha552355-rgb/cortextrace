// Offline-first delivery of governance records to the fleet server (items 77 to 79, 81 edge case "withdrawal while
// offline"). Records are validated against the frozen route table, kept in ws_d_outbox, and retried with backoff until
// the server acknowledges. The transport (mTLS, enrolment certificate) is the fleet client of WS-C; tests use a stub.
import { randomUUID } from 'node:crypto';
import { FLEET_ROUTES } from '../contracts/fleet.ts';
import type { Store } from '../storage/db.ts';

export interface FleetTransport {
  /** Calls one route of FLEET_ROUTES by op with the Idempotency-Key header; resolves with the parsed response body, throws on failure. */
  call(op: string, body: unknown, idempotencyKey: string): Promise<unknown>;
  /** an error with `permanent: true` (the server refused the record, 4xx) does not block the records behind it */
}

const OPS = new Map(FLEET_ROUTES.map((r) => [r.op, r]));

export class Outbox {
  private store: Store;
  private busy = false;
  constructor(store: Store) { this.store = store; }

  enqueue(op: string, body: unknown, key: string = randomUUID()) {
    const route = OPS.get(op);
    if (!route?.body || !route.auth.includes('device')) throw new Error(`not a device route: ${op}`);
    const parsed = route.body.parse(body); // never queue something the server must refuse
    this.store.db.prepare('INSERT OR IGNORE INTO ws_d_outbox (op, body, idempotency_key, next_at, created_at) VALUES (?,?,?,?,?)').run(op, JSON.stringify(parsed), key, 0, Date.now());
    return key;
  }

  pending(): number { return Number((this.store.db.prepare('SELECT COUNT(*) n FROM ws_d_outbox').get() as { n: number }).n); }

  /** Sends what is due, oldest first; stops at the first failure so order is kept. Returns the number delivered. */
  async flush(transport: FleetTransport | null, isStopped: () => boolean): Promise<number> {
    if (!transport || this.busy) return 0;
    this.busy = true;
    let sent = 0;
    try {
      const rows = this.store.db.prepare('SELECT * FROM ws_d_outbox WHERE next_at <= ? ORDER BY id LIMIT 100').all(Date.now()) as { id: number; op: string; body: string; idempotency_key: string; attempts: number }[];
      for (const r of rows) {
        if (isStopped()) break;
        try {
          const res = await transport.call(r.op, JSON.parse(r.body), r.idempotency_key);
          const route = OPS.get(r.op)!;
          if (route.response && typeof route.response === 'object') route.response.parse(res);
          if (isStopped()) break;
          this.store.db.prepare('DELETE FROM ws_d_outbox WHERE id = ?').run(r.id);
          sent++;
        } catch (e) {
          if (isStopped()) break;
          // a record the server refuses for good (4xx) would block every record behind it: it waits an hour per try and the others go on
          if ((e as { permanent?: boolean }).permanent) {
            this.store.db.prepare('UPDATE ws_d_outbox SET attempts = attempts + 1, next_at = ?, last_error = ? WHERE id = ?').run(Date.now() + 3600_000, String((e as Error).message).slice(0, 300), r.id);
            continue;
          }
          const delay = Math.min(3600_000, 30_000 * 2 ** r.attempts);
          this.store.db.prepare('UPDATE ws_d_outbox SET attempts = attempts + 1, next_at = ?, last_error = ? WHERE id = ?').run(Date.now() + delay, String((e as Error).message).slice(0, 300), r.id);
          break;
        }
      }
    } finally { this.busy = false; }
    return sent;
  }
}
