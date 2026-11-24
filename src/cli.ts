import { parseArgs } from 'node:util';
import { join } from 'node:path';
import { readFileSync, existsSync } from 'node:fs';
import { request } from 'node:http';
import { startRuntime, defaultDataDir } from './runtime.ts';
import { socketPath, loadDeviceId } from './core/engine.ts';
import { ConfigStore } from './core/config.ts';
import { Store } from './storage/db.ts';
import { AuditLog } from './storage/audit.ts';
import { verifyAudit } from './core/remote-anchor.ts';

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    'data-dir': { type: 'string' },
    'no-collectors': { type: 'boolean', default: false },
    reason: { type: 'string' },
    out: { type: 'string' },
    json: { type: 'boolean', default: false },
    help: { type: 'boolean', short: 'h', default: false },
  },
});

const HELP = `cortextrace (headless)

  cortextrace [engine]                 run the engine (no UI)
  cortextrace audit verify [--json]    recompute the audit chain; check local and signed remote anchors
                                       exit code 0 = verified, 2 = verification failed
  cortextrace audit export --out FILE  write the audit chain as JSONL
  cortextrace device-id                print this installation's device id (for anchor receiver provisioning)
  cortextrace alerts ack <alert-id> [--reason TEXT]
                                       acknowledge an alert through a running headless engine
                                       (user-only socket + per-run control token; not available
                                       while the desktop app owns the data directory)

  --data-dir <dir>    data directory (default ${defaultDataDir()})
  --no-collectors     engine: disable process/network/filesystem collectors (ingest-only)`;

const dataDir = values['data-dir'] ?? defaultDataDir();
const [cmd = 'engine', sub, arg] = positionals;

if (values.help) {
  console.log(HELP);
  process.exit(0);
}

if (cmd === 'engine') {
  const rt = await startRuntime({ dataDir, collectors: !values['no-collectors'], headless: true });
  const c = rt.engine.cfg();
  console.log(`Cortextrace engine running
  data:   ${dataDir}
  api:    ${rt.api ? `http://127.0.0.1:${c.api.port}` : 'TCP off or unavailable'}
  socket: ${rt.socket ? socketPath(dataDir) : 'off or unavailable'}
  otlp:   ${rt.otlp ? `http://127.0.0.1:${c.monitoring.otlp.port}` : 'unavailable'}
  tokens: ${join(dataDir, 'tokens.json')} (rotated every launch)`);
  for (const e of rt.errors) console.warn(`warning: ${e}`);
  let stopping = false;
  for (const sig of ['SIGINT', 'SIGTERM'] as const) {
    process.on(sig, async () => {
      if (stopping) return;
      stopping = true;
      await rt.stop();
      process.exit(0);
    });
  }
} else if (cmd === 'audit' && (sub === 'verify' || sub === 'export')) {
  const cfg = new ConfigStore(dataDir).current;
  const store = new Store(join(dataDir, 'cortextrace.db'));
  const audit = new AuditLog(store, join(dataDir, 'audit-anchors.jsonl'));
  try {
    if (sub === 'export') {
      if (!values.out) throw new Error('--out FILE is required');
      const r = await audit.export(values.out);
      console.log(`exported ${r.count} entries to ${values.out} (head ${r.head_seq} ${r.head_hash})`);
    } else {
      const a = cfg.audit;
      const remote = a.remote_anchor_url ? { url: a.remote_anchor_url, token_file: a.remote_anchor_token_file ?? '', key_sha256: a.remote_anchor_key_sha256, device_id: loadDeviceId(dataDir) } : null;
      const r = await verifyAudit(audit, remote);
      if (values.json) console.log(JSON.stringify(r, null, 2));
      else {
        console.log(`${r.ok ? 'VERIFIED' : 'FAILED'}: ${r.checked} entries, head ${r.head_seq} ${r.head_hash.slice(0, 16)}…`);
        if (r.remote) console.log(`remote: ${r.remote.checked} signed anchors, last at ${r.remote.last_seq ?? '-'}, ${r.remote.unanchored_entries} entries not yet anchored remotely`);
        else console.log('remote: not configured (tamper-evident against accidents only, not against a same-user attacker)');
        for (const p of r.problems) console.log(`  ${p.severity}${p.seq != null ? ` @${p.seq}` : ''} ${p.code}: ${p.message}`);
      }
      process.exitCode = r.ok ? 0 : 2;
    }
  } finally {
    store.close();
  }
} else if (cmd === 'device-id') {
  // The id to enrol with the remote anchor receiver (scripts/provision.ts --device <id>).
  console.log(loadDeviceId(dataDir));
} else if (cmd === 'alerts' && sub === 'ack' && arg) {
  const tokenFile = join(dataDir, 'control.token');
  if (!existsSync(tokenFile)) {
    console.error('No headless engine is running for this data directory (control.token missing). With the desktop app, acknowledge alerts in the app.');
    process.exit(1);
  }
  const token = readFileSync(tokenFile, 'utf8').trim();
  const body = JSON.stringify(values.reason ? { reason: values.reason } : {});
  const res = await new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = request({ socketPath: socketPath(dataDir), path: `/api/v2/control/alerts/${encodeURIComponent(arg)}/acknowledge`, method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, 'content-length': Buffer.byteLength(body) } }, (m) => {
      let t = '';
      m.on('data', (c) => (t += c));
      m.on('end', () => resolve({ status: m.statusCode ?? 0, text: t }));
    });
    r.on('error', reject);
    r.end(body);
  }).catch((e) => ({ status: 0, text: (e as Error).message }));
  if (res.status === 200) console.log(`acknowledged ${arg}`);
  else {
    let msg = res.text;
    try { msg = JSON.parse(res.text).error?.message ?? msg; } catch { /* raw */ }
    console.error(`failed (${res.status || 'no connection'}): ${msg}`);
    process.exitCode = 1;
  }
} else {
  console.error(HELP);
  process.exit(1);
}
