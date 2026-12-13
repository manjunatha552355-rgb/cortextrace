// Live feed (WSC-28): GET /v2/stream as Server-Sent Events, fed by `app.services.publish(tenant, topic, data)` which the
// ingest and approval routes call after their transaction commits. Authentication, roles and the tenant come from the same
// pipeline as every other route (FleetApp.handle), subscribers are keyed by the principal's tenant so a tenant can only
// ever receive its own messages, and a device-scoped person only gets messages about devices in their scope.
// ponytail: in-process fan-out, so a message published on one node reaches only the subscribers of that node; use
// Postgres LISTEN/NOTIFY or a broker when the server runs on several nodes. Clients re-read the list routes on reconnect.
import { FLEET_ROUTES, STREAM_TOPICS } from '../src/contracts/fleet.ts';
import { ApiError, deviceVisibility, scopeFor, type FleetApp, type Principal } from './app.ts';

/** Topics with a producer; the other STREAM_TOPICS are accepted by the contract and refused here until they have one. */
export const SERVED_TOPICS = ['events', 'alerts', 'approvals', 'incidents'] as const;
type Topic = (typeof SERVED_TOPICS)[number];
const TOPIC_OP: Record<Topic, string> = { events: 'listEvents', alerts: 'listEvents', approvals: 'listApprovals', incidents: 'listIncidents' };
const route = (op: string) => FLEET_ROUTES.find((r) => r.op === op)!;

/** Same decision FleetApp.authorize takes for the list route behind the topic. */
function mayRead(p: Principal, topic: Topic): boolean {
  const op = TOPIC_OP[topic];
  const r = route(op);
  if (p.kind === 'api_key') { const need = scopeFor(r); return p.scopes.includes(need) || (p.scopes.includes('admin') && need !== 'ingest'); }
  if (p.kind !== 'user') return false;
  return !p.denied_ops.includes(op) && (p.roles.some((x) => r.roles.includes(x)) || p.custom_ops.includes(op));
}

interface Sub { tenant: string; topics: Set<string>; deliver(topic: string, data: Record<string, unknown>): void }
export interface StreamOptions { maxMs?: number; heartbeatMs?: number; perPrincipal?: number; maxQueue?: number }

export function registerStream(app: FleetApp, o: StreamOptions = {}) {
  const { maxMs = 10 * 60_000, heartbeatMs = 25_000, perPrincipal = 10, maxQueue = 1000 } = o;
  const subs = new Map<string, Set<Sub>>();
  const open = new Map<string, number>();

  app.services.publish = (tenant: string, topic: string, data: Record<string, unknown>) => { for (const s of subs.get(tenant) ?? []) if (s.topics.has(topic)) s.deliver(topic, data); };

  app.register({
    async stream(ctx) {
      const p = ctx.principal;
      if (p.kind !== 'user' && p.kind !== 'api_key') throw new ApiError(403, 'forbidden', 'not allowed');
      const asked = ctx.query.topics ? (ctx.query.topics as string).split(',').map((t) => t.trim()).filter(Boolean) : null;
      for (const t of asked ?? []) {
        if (!(STREAM_TOPICS as readonly string[]).includes(t)) throw new ApiError(422, 'validation_failed', `unknown topic: ${t.slice(0, 40)}`);
        if (!(SERVED_TOPICS as readonly string[]).includes(t)) throw new ApiError(422, 'validation_failed', `topic ${t} is not served on this server yet`);
      }
      const want = [...new Set((asked ?? SERVED_TOPICS) as readonly Topic[])];
      const topics = want.filter((t) => mayRead(p, t));
      if (!topics.length || (asked && topics.length !== want.length)) throw new ApiError(403, 'forbidden', 'your role may not read this feed');
      if ((open.get(p.id) ?? 0) >= perPrincipal) throw new ApiError(429, 'rate_limited', 'too many open live connections; close one and retry');

      const tenant = p.tenant_id;
      const scoped = p.kind === 'user' && p.device_groups !== null;
      ctx.raw = {
        status: 200, headers: { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store', 'x-accel-buffering': 'no' }, body: '',
        stream: (push, end) => {
          open.set(p.id, (open.get(p.id) ?? 0) + 1);
          let seq = 0, queued = 0, closed = false;
          let chain: Promise<void> = Promise.resolve();
          const sub: Sub = {
            tenant, topics: new Set(topics),
            deliver(topic, data) {
              if (closed) return;
              if (++queued > maxQueue) { stop(); end(); return; } // a client this far behind re-reads the list routes after reconnecting
              chain = chain.then(async () => {
                queued--;
                if (closed) return;
                if (scoped) {
                  const params: unknown[] = [String(data.device_id ?? '')];
                  const vis = deviceVisibility(p, params, 'dv');
                  if (!data.device_id || !(await app.db.tx(tenant, (q) => q(`SELECT 1 FROM devices dv WHERE dv.device_id = $1 AND ${vis}`, params))).length) return;
                }
                push(`id: ${seq}\nevent: message\ndata: ${JSON.stringify({ type: 'message', topic, seq: seq++, data })}\n\n`);
              }).catch(() => {});
            },
          };
          const set = subs.get(tenant) ?? subs.set(tenant, new Set()).get(tenant)!;
          set.add(sub);
          const beat = setInterval(() => push(': keep-alive\n\n'), heartbeatMs);
          const limit = setTimeout(() => { stop(); end(); }, maxMs);
          beat.unref(); limit.unref();
          function stop() {
            if (closed) return;
            closed = true;
            clearInterval(beat); clearTimeout(limit);
            set.delete(sub);
            if (!set.size) subs.delete(tenant);
            open.set(p.id, (open.get(p.id) ?? 1) - 1);
          }
          push(`retry: 5000\nevent: ack\ndata: ${JSON.stringify({ type: 'ack', id: topics.join(',') })}\n\n`);
          return stop;
        },
      };
      return null;
    },
  });
}
