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

const argv = process.argv.slice(2);
const dashdash = argv.indexOf('--');
const childArgv = dashdash >= 0 ? argv.slice(dashdash + 1) : [];
const { values, positionals } = parseArgs({
  args: dashdash >= 0 ? argv.slice(0, dashdash) : argv,
  allowPositionals: true,
  options: {
    'data-dir': { type: 'string' },
    'no-collectors': { type: 'boolean', default: false },
    reason: { type: 'string' },
    agent: { type: 'string' },
    comment: { type: 'string' },
    event: { type: 'string' },
    out: { type: 'string' },
    key: { type: 'string' },
    mode: { type: 'string' },
    days: { type: 'string' },
    'pack-file': { type: 'string' },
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
  cortextrace run [--agent TYPE] -- <command> [args]
                                       run an agent through the egress proxy (per-session credential)
  cortextrace policy lint <file>       validate gate policy YAML (schema, regex safety)
  cortextrace policy test <file> --event '<ActionRequest JSON>'
                                       show which policy decides an action
  cortextrace policy apply <file> --comment TEXT [--reason TEXT]
                                       store policies through a running headless engine
  cortextrace sessions kill <session-id> --reason TEXT
                                       kill a session through a running headless engine
  cortextrace alerts ack <alert-id> [--reason TEXT]
                                       acknowledge an alert through a running headless engine
                                       (user-only socket + per-run control token; not available
                                       while the desktop app owns the data directory)

  cortextrace compliance verify <pack dir or bundle.json> [--key publisher.pub.json]
                                       verify an evidence pack offline: signature, every file hash, no extra files
  cortextrace compliance generate <framework> [--days N] [--mode summary|full] [--reason TEXT]
                                       generate an evidence pack through a running headless engine
  cortextrace pack refresh             fetch and verify the signed rule pack index (marketplace.source_url)
  cortextrace pack install <pack-id> [--pack-file FILE] [--reason TEXT]
                                       install a signed pack (to dry-run) through a running headless engine
  cortextrace pack promote <item-id> | uninstall <pack-id> [--reason TEXT]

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
} else if (cmd === 'run') {
  // Launch the agent with HTTP(S)_PROXY pointing at the egress proxy. The proxy credential is per session; agents that
  // ignore proxy settings are not covered (enforcement for those comes with the sensor, M8).
  if (!childArgv.length) { console.error('usage: cortextrace run [--agent TYPE] -- <command> [args]'); process.exit(1); }
  const cfg = new ConfigStore(dataDir).current;
  const tokens = JSON.parse(readFileSync(join(dataDir, 'tokens.json'), 'utf8'));
  const api = `http://127.0.0.1:${cfg.api.port}`;
  const agent = values.agent ?? 'custom';
  const open = await fetch(`${api}/api/v2/egress/sessions`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify({ agent_type: agent }) })
    .catch((e) => { console.error(`Cortextrace is not reachable at ${api}: ${(e as Error).message}`); process.exit(1); });
  if (!open.ok) { console.error(`could not open an egress session: ${open.status} ${await open.text()}`); process.exit(1); }
  const sess = (await open.json()) as { session_id: string; token: string; proxy: string };
  const u = new URL(sess.proxy);
  u.username = 'cortextrace';
  u.password = sess.token;
  const proxyUrl = u.toString().replace(/\/$/, '');
  const { spawn } = await import('node:child_process');
  const child = spawn(childArgv[0]!, childArgv.slice(1), {
    stdio: 'inherit', shell: process.platform === 'win32', // .cmd shims (npm, npx) need a shell on Windows
    env: {
      ...process.env, HTTPS_PROXY: proxyUrl, HTTP_PROXY: proxyUrl, https_proxy: proxyUrl, http_proxy: proxyUrl,
      NO_PROXY: 'localhost,127.0.0.1,::1', no_proxy: 'localhost,127.0.0.1,::1', NODE_USE_ENV_PROXY: '1', CORTEXTRACE_SESSION_ID: sess.session_id,
    },
  });
  const close = () => fetch(`${api}/api/v2/egress/sessions/${encodeURIComponent(sess.session_id)}/close`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify({ token: sess.token }) }).catch(() => {});
  for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => child.kill(sig));
  const code = await new Promise<number>((r) => child.on('exit', (c, signal) => r(c ?? (signal ? 1 : 0))));
  await close();
  process.exitCode = code;
} else if (cmd === 'policy' && (sub === 'lint' || sub === 'test') && arg) {
  // Offline: needs no engine. Files are never loaded live; `policy apply` stores them.
  const { parsePolicies, shadowed, evaluate } = await import('./gate/policy.ts');
  const { actionRequestSchema } = await import('./gate/action.ts');
  const r = parsePolicies(readFileSync(arg, 'utf8'));
  if (sub === 'lint') {
    for (const e of r.errors) console.error(`error: ${e}`);
    for (const w of shadowed(r.policies)) console.warn(`warning: ${w}`);
    if (!r.errors.length) console.log(`ok: ${r.policies.length} policies`);
    process.exitCode = r.errors.length ? 1 : 0;
  } else {
    if (r.errors.length) { for (const e of r.errors) console.error(`error: ${e}`); process.exit(1); }
    if (!values.event) { console.error('--event <ActionRequest JSON> is required'); process.exit(1); }
    const req = actionRequestSchema.parse(JSON.parse(values.event));
    const all = r.policies.map((x) => ({ ...x, spec: { ...x.spec, mode: 'enforce' as const } }));
    const out = evaluate(all, req);
    console.log(out.winner ? `${out.winner.decision} (policy ${out.winner.policy.metadata.id}; matched: ${out.matched.map((x) => x.metadata.id).join(', ')})` : 'no policy matches');
  }
} else if (cmd === 'compliance' && sub === 'verify' && arg) {
  // Offline: needs no engine. Compares against a key you obtained out of band when --key is given.
  const { verifyPackFiles, readPackSource } = await import('./compliance/service.ts');
  const { publicKeySchema } = await import('./core/signed-docs.ts');
  const key = values.key ? publicKeySchema.parse(JSON.parse(readFileSync(values.key, 'utf8'))) : undefined;
  const v = verifyPackFiles(readPackSource(arg), key);
  if (values.json) console.log(JSON.stringify(v, null, 2));
  else {
    for (const p of v.problems) console.error(`problem: ${p}`);
    console.log(v.ok ? `ok: ${v.files_checked} files verified; signing key ${v.key_id} (fingerprint ${v.key_fingerprint})${v.key_trusted ? ', matches the trusted key' : ', NOT compared with a trusted key (use --key)'}` : 'FAILED');
  }
  process.exitCode = v.ok ? 0 : 2;
} else if ((cmd === 'compliance' && sub === 'generate' && arg) || (cmd === 'pack' && ['refresh', 'install', 'promote', 'uninstall'].includes(sub ?? ''))) {
  const tokenFile = join(dataDir, 'control.token');
  if (!existsSync(tokenFile)) { console.error('No headless engine is running for this data directory (control.token missing). With the desktop app, use the app.'); process.exit(1); }
  const reason = values.reason ? { reason: values.reason } : {};
  let path: string, payload: unknown;
  if (cmd === 'compliance') {
    const to = Date.now();
    path = `/api/v2/control/compliance/${encodeURIComponent(arg ?? "")}/packs`;
    payload = { from: to - Number(values.days ?? 30) * 86400_000, to, mode: values.mode ?? 'summary', ...reason };
  } else if (sub === 'refresh') { path = '/api/v2/control/marketplace/refresh'; payload = {}; }
  else if (!arg) { console.error('an id is required'); process.exit(1); }
  else if (sub === 'install') { path = `/api/v2/control/marketplace/items/${encodeURIComponent(arg)}/install`; payload = { ...(values['pack-file'] ? { pack_file: readFileSync(values['pack-file'], 'utf8') } : {}), ...reason }; }
  else { path = `/api/v2/control/marketplace/items/${encodeURIComponent(arg)}/${sub}`; payload = reason; }
  const r = await controlCall(path, payload, readFileSync(tokenFile, 'utf8').trim());
  if (r.status === 200) console.log(r.text);
  else { console.error(`failed (${r.status || 'no connection'}): ${errorText(r.text)}`); process.exitCode = 1; }
} else if ((cmd === 'policy' && sub === 'apply' && arg) || (cmd === 'sessions' && sub === 'kill' && arg)) {
  const isApply = cmd === 'policy';
  if (isApply && !values.comment) { console.error('--comment is required'); process.exit(1); }
  if (!isApply && !values.reason) { console.error('--reason is required'); process.exit(1); }
  const tokenFile = join(dataDir, 'control.token');
  if (!existsSync(tokenFile)) { console.error('No headless engine is running for this data directory (control.token missing). With the desktop app, use the app.'); process.exit(1); }
  const path = isApply ? '/api/v2/control/policies/apply' : `/api/v2/control/sessions/${encodeURIComponent(arg)}/kill`;
  const payload = isApply ? { yaml: readFileSync(arg, 'utf8'), comment: values.comment, ...(values.reason ? { reason: values.reason } : {}) } : { reason: values.reason };
  const r = await controlCall(path, payload, readFileSync(tokenFile, 'utf8').trim());
  if (r.status === 200) console.log(r.text);
  else { console.error(`failed (${r.status || 'no connection'}): ${errorText(r.text)}`); process.exitCode = 1; }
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

function controlCall(path: string, payload: unknown, token: string) {
  const body = JSON.stringify(payload);
  return new Promise<{ status: number; text: string }>((resolve) => {
    const r = request({ socketPath: socketPath(dataDir), path, method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, 'content-length': Buffer.byteLength(body) } }, (m) => {
      let t = '';
      m.on('data', (c) => (t += c));
      m.on('end', () => resolve({ status: m.statusCode ?? 0, text: t }));
    });
    r.on('error', (e) => resolve({ status: 0, text: e.message }));
    r.end(body);
  });
}

function errorText(t: string) {
  try { return JSON.parse(t).error?.message ?? t; } catch { return t; }
}
