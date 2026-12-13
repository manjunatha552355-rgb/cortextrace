#!/usr/bin/env node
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
// The MCP shim runs this file: the engine's default shim (EngineOptions.shim) reads CORTEXTRACE_CLI. A user value wins.
process.env.CORTEXTRACE_CLI ??= import.meta.filename;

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
    secret: { type: 'string', multiple: true },
    intercept: { type: 'boolean', default: false },
    ttl: { type: 'string' },
    'server-id': { type: 'string' },
    client: { type: 'string' },
    url: { type: 'string' },
    comment: { type: 'string' },
    event: { type: 'string' },
    out: { type: 'string' },
    key: { type: 'string' },
    mode: { type: 'string' },
    days: { type: 'string' },
    'pack-file': { type: 'string' },
    json: { type: 'boolean', default: false },
    profile: { type: 'string' },
    project: { type: 'string' },
    scope: { type: 'string' },
    point: { type: 'string' },
    files: { type: 'string' },
    'dry-run': { type: 'boolean', default: false },
    enrol: { type: 'boolean', default: false },
    server: { type: 'string' },
    token: { type: 'string' },
    'ca-file': { type: 'string' },
    'ca-sha256': { type: 'string' },
    'tls-cert': { type: 'string' },
    'tls-key': { type: 'string' },
    'block-list': { type: 'string' },
    listen: { type: 'string' },
    'publisher-key': { type: 'string' },
    'current-sequence': { type: 'string' },
    help: { type: 'boolean', short: 'h', default: false },
  },
});

const HELP = `cortextrace (headless)

  cortextrace [engine]                 run the engine (no UI)
  cortextrace audit verify [--json]    recompute the audit chain; check local and signed remote anchors
                                       exit code 0 = verified, 2 = verification failed
  cortextrace audit export --out FILE  write the audit chain as JSONL
  cortextrace engine --enrol --server https://fleet.example --token TOKEN [--ca-sha256 HEX | --ca-file ca.pem]
                                       enrol this device with a fleet server (token is used once, never stored)
  cortextrace verify <file> --publisher-key key.pub.pem
                                       verify a release artefact against its signed provenance
  cortextrace device-id                print this installation's device id (for anchor receiver provisioning)
  cortextrace run [--agent TYPE] [--secret NAME=ref:ID]... [--ttl SECONDS] [--intercept] -- <command> [args]
                                       run an agent through the egress proxy (per-session credential).
                                       --secret: the broker injects a short-lived credential into the child's
                                       environment only (value never printed or written to disk).
                                       --intercept: redact LLM traffic of this child only (local CA trusted by this child)
  cortextrace mcp-proxy --server-id ID [--client NAME] (-- <command> [args] | --url URL)
                                       MCP shim: sits between an agent and one MCP server (item 9); configs are
                                       rewritten to call it from the app, never by hand
  cortextrace ci [--agent TYPE] -- <command> [args]
                                       CI wrapper: runs the command under a throw-away headless engine and the egress proxy,
                                       applies CORTEXTRACE_POLICY_FILE, flushes (10 s cap), uploads events when
                                       CORTEXTRACE_SERVER_URL is set (OIDC token exchange), exits 3 when the gate denied
                                       something (ci.fail_on_deny)
  cortextrace policy lint <file>       validate gate policy YAML (schema, regex safety)
  cortextrace policy test <file> --event '<ActionRequest JSON>'
                                       show which policy decides an action
  cortextrace policy apply <file> --comment TEXT [--reason TEXT]
                                       store policies through a running headless engine
  cortextrace sessions kill <session-id> --reason TEXT
                                       kill a session through a running headless engine
  cortextrace governance rotate-key --reason TEXT
                                       replace the governance signing key (consent records, audit cuts) through a running
                                       headless engine; the new key is signed by the old one for the fleet server
  cortextrace consent accept --reason TEXT
                                       headless engine in managed mode: an admin accepts the
                                       notice on behalf of the service account (all items)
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
  cortextrace sandbox run [--profile relaxed|standard|strict] [--project DIR] [--agent TYPE] -- <command> [args]
                                       run an agent in an OS sandbox (strict: on a copy, you choose the files to merge back)
  cortextrace rollback <session-id> --reason TEXT [--scope session|point|files] [--point EPOCH_MS] [--files a,b] [--dry-run]
                                       restore files a session changed (headless engine control socket)
  cortextrace canaries deploy|retire --reason TEXT
                                       place or remove canary tokens and decoy files
  cortextrace offline import <bundle.ctbundle> --reason TEXT
                                       import a signed offline bundle (rules, intel, OSV, price table)
  cortextrace admission --tls-cert FILE --tls-key FILE --block-list FILE [--listen 0.0.0.0:8443]
                                       Kubernetes admission webhook (deploy/k8s/daemonset.yaml). The block list is JSON:
                                       { "blocked_images": ["docker.io/evil/*"], "blocked_mcp": ["evil-mcp"] }
  cortextrace native-host              browser extension native messaging host (stdin and stdout frames)

  --data-dir <dir>    data directory (default ${defaultDataDir()})
  --no-collectors     engine: disable process/network/filesystem collectors (ingest-only)`;

const dataDir = values['data-dir'] ?? defaultDataDir();
const [cmd = 'engine', sub, arg] = positionals;

if (values.help) {
  console.log(HELP);
  process.exit(0);
}

if (values.enrol) {
  if (!values.server || !values.token) throw new Error('usage: cortextrace engine --enrol --server https://fleet.example --token TOKEN [--ca-sha256 HEX | --ca-file ca.pem]');
  const { enrolDevice } = await import('./fleet/link.ts');
  const { VERSION } = await import('./core/engine.ts');
  const c = await enrolDevice(dataDir, { server_url: values.server, token: values.token, ca_pem: values['ca-file'] ? readFileSync(values['ca-file'], 'utf8') : undefined, ca_sha256: values['ca-sha256'] }, VERSION);
  new ConfigStore(dataDir).update({ fleet: { server_url: values.server } });
  console.log(`enrolled as device ${c.state.device_id} in tenant ${c.state.tenant_id}; certificate valid until ${new Date(c.state.not_after).toISOString()}`);
} else if (cmd === 'engine') {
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
} else if (cmd === 'admission') {
  const { 'tls-cert': cert, 'tls-key': key, 'block-list': list } = values;
  if (!cert || !key || !list) { console.error('usage: cortextrace admission --tls-cert FILE --tls-key FILE --block-list FILE [--listen 0.0.0.0:8443]'); process.exit(1); }
  const { z } = await import('zod');
  const { admissionServer } = await import('./integrations/ci.ts');
  const schema = z.strictObject({ blocked_images: z.array(z.string().min(1)).default([]), blocked_mcp: z.array(z.string().min(1)).default([]) });
  const lists = () => schema.parse(JSON.parse(readFileSync(list, 'utf8')));
  lists(); // a wrong file is reported at start, not at the first pod
  const [host, port] = /^(.*):(\d+)$/.exec(values.listen ?? '0.0.0.0:8443')?.slice(1) ?? [];
  if (!port) { console.error('--listen expects HOST:PORT'); process.exit(1); }
  const srv = admissionServer({ cert: readFileSync(cert, 'utf8'), key: readFileSync(key, 'utf8'), lists });
  srv.listen(Number(port), host, () => console.log(`admission webhook listening on ${host}:${port}`));
  for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => { srv.close(() => process.exit(0)); srv.closeIdleConnections(); });
} else if (cmd === 'verify') {
  // cortextrace verify <file> --publisher-key key.pub.pem [--current-sequence N]; reads <file>.provenance.json
  const file = sub;
  if (!file || !values['publisher-key']) throw new Error('usage: cortextrace verify <file> --publisher-key <public key PEM>');
  const { verifyArtifact } = await import('./fleet/artifact.ts');
  const { readFileSync } = await import('node:fs');
  const { createPublicKey } = await import('node:crypto');
  const r = verifyArtifact(file, JSON.parse(readFileSync(`${file}.provenance.json`, 'utf8')), { publisher: createPublicKey(readFileSync(String(values['publisher-key']), 'utf8')), current_sequence: Number(values['current-sequence'] ?? 0) });
  console.log(r.ok ? `VERIFIED ${file}` : `FAILED ${file}: ${r.error}`);
  if (!r.ok) process.exitCode = 1;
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
} else if (cmd === 'mcp-proxy') {
  // Item 9.4: stdout is the MCP channel, so everything diagnostic goes to stderr.
  const serverId = values['server-id'];
  if (!serverId || (!childArgv.length && !values.url)) { console.error('usage: cortextrace mcp-proxy --server-id ID [--client NAME] (-- <command> [args] | --url URL)'); process.exit(1); }
  const cfg = new ConfigStore(dataDir).current;
  const { runShim } = await import('./supply/shim.ts');
  process.exitCode = await runShim({ serverId, client: values.client ?? 'unknown', command: childArgv.length ? childArgv : null, url: values.url ?? null, dataDir, apiBase: `http://127.0.0.1:${cfg.api.port}` });
  process.exit();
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
  const open = await fetch(`${api}/api/v2/egress/sessions`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify({ agent_type: agent, root_pid: process.pid, ...(values.intercept ? { intercept: true } : {}) }) })
    .catch((e) => { console.error(`Cortextrace is not reachable at ${api}: ${(e as Error).message}`); process.exit(1); });
  if (!open.ok) { console.error(`could not open an egress session: ${open.status} ${await open.text()}`); process.exit(1); }
  const sess = (await open.json()) as { session_id: string; token: string; proxy: string; ca_env?: Record<string, string> };
  // Broker credentials (item 5): requested by this wrapper process (the root of the session's process tree) and injected into
  // the child's environment only. The broker checks the session credential, this pid and this connection (never trust the claim).
  const injected: Record<string, string> = {};
  for (const spec of values.secret ?? []) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=ref:([a-z0-9][a-z0-9._-]{0,63})$/.exec(spec);
    if (!m) { console.error(`--secret expects NAME=ref:ID, got "${spec.replace(/=.*/, '=…')}"`); process.exit(1); }
    const r = await fetch(`${api}/api/v2/broker/request`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` },
      body: JSON.stringify({ session_token: sess.token, caller_pid: process.pid, ref_id: m[2], purpose: `cortextrace run: ${childArgv[0]}`, delivery: 'env', ...(values.ttl ? { ttl_s: Number(values.ttl) } : {}) }) }).catch(() => null);
    if (!r || !r.ok) {
      const msg = r ? errorText(await r.text()) : 'engine not reachable';
      console.error(`secret ${m[2]} was not delivered: ${msg}`);
      await fetch(`${api}/api/v2/egress/sessions/${encodeURIComponent(sess.session_id)}/close`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify({ token: sess.token }) }).catch(() => {});
      process.exit(1);
    }
    const j = (await r.json()) as { value: string; lease_only: boolean; expires_at: number };
    injected[m[1]!] = j.value;
    console.error(`cortextrace: ${m[1]} injected from ${m[2]}, expires ${new Date(j.expires_at).toISOString()}${j.lease_only ? ' (lease only, not revocable at the vault)' : ''}`);
  }
  const u = new URL(sess.proxy);
  u.username = 'cortextrace';
  u.password = sess.token;
  const proxyUrl = u.toString().replace(/\/$/, '');
  const { spawnCommand } = await import('./core/spawn-command.ts');
  const child = spawnCommand(childArgv[0]!, childArgv.slice(1), {
    stdio: 'inherit',
    env: {
      ...process.env, ...injected, ...(sess.ca_env ?? {}), HTTPS_PROXY: proxyUrl, HTTP_PROXY: proxyUrl, https_proxy: proxyUrl, http_proxy: proxyUrl,
      NO_PROXY: 'localhost,127.0.0.1,::1', no_proxy: 'localhost,127.0.0.1,::1', NODE_USE_ENV_PROXY: '1', CORTEXTRACE_SESSION_ID: sess.session_id,
    },
  });
  const close = () => fetch(`${api}/api/v2/egress/sessions/${encodeURIComponent(sess.session_id)}/close`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify({ token: sess.token }) }).catch(() => {});
  for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => child.kill(sig));
  const code = await new Promise<number>((r) => { child.on('error', (e) => { console.error(`cortextrace: ${childArgv[0]} could not be started: ${e.message}`); r(127); }); child.on('exit', (c, signal) => r(c ?? (signal ? 1 : 0))); });
  await close();
  process.exitCode = code;
} else if (cmd === 'ci') {
  if (!childArgv.length) { console.error('usage: cortextrace ci [--agent TYPE] -- <command> [args]'); process.exit(1); }
  const { mkdtempSync, writeFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { runCi } = await import('./integrations/ci.ts');
  const { SYSTEM_CHANGE } = await import('./core/config.ts');
  // a throw-away data dir per job (ephemeral runners); no TCP API, so parallel jobs on one runner cannot collide
  const dir = values['data-dir'] ?? mkdtempSync(join(tmpdir(), 'cortextrace-ci-'));
  if (!existsSync(join(dir, 'config.json'))) writeFileSync(join(dir, 'config.json'), JSON.stringify({ api: { tcp_enabled: false }, monitoring: { otlp: { enabled: false } } }), { mode: 0o600 });
  const rt = await startRuntime({ dataDir: dir, collectors: false, headless: true });
  try {
    const policy = process.env.CORTEXTRACE_POLICY_FILE;
    if (policy) {
      try { rt.engine.savePolicies(readFileSync(policy, 'utf8'), 'CI policy bundle', SYSTEM_CHANGE); } catch (e) { console.error(`policy bundle rejected: ${(e as Error).message}`); await rt.stop(); process.exit(4); }
    }
    const run = await runCi({ engine: rt.engine, command: childArgv, agent: values.agent, fetch: (u, i) => fetch(u, i), serverUrl: process.env.CORTEXTRACE_SERVER_URL ?? null, failOnDeny: process.env.CORTEXTRACE_FAIL_ON_DENY ? process.env.CORTEXTRACE_FAIL_ON_DENY !== 'false' : undefined });
    if (run.denied > 0) console.error(`cortextrace: ${run.denied} action${run.denied === 1 ? '' : 's'} denied by the gate during this job${run.exit_code === 3 ? ' (failing the job; set ci.fail_on_deny=false to only report)' : ''}`);
    if (run.upload_error) console.error(`cortextrace: events were not uploaded: ${run.upload_error}`);
    process.exitCode = run.exit_code;
  } finally {
    await rt.stop();
    if (!values['data-dir']) rmSync(dir, { recursive: true, force: true });
  }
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
} else if (cmd === 'governance' && sub === 'rotate-key') {
  if (!values.reason?.trim()) { console.error('--reason is required'); process.exit(1); }
  const tokenFile = join(dataDir, 'control.token');
  if (!existsSync(tokenFile)) { console.error('No headless engine is running for this data directory (control.token missing). With the desktop app, rotate the key in Settings, Backups.'); process.exit(1); }
  const r = await controlCall('/api/v2/control/governance/rotate-key', { reason: values.reason }, readFileSync(tokenFile, 'utf8').trim());
  if (r.status === 200) console.log(`governance signing key rotated; new key fingerprint ${(JSON.parse(r.text) as { fingerprint: string }).fingerprint}. The fleet server is told with the next delivery.`);
  else { console.error(`failed (${r.status || 'no connection'}): ${errorText(r.text)}`); process.exitCode = 1; }
} else if (cmd === 'consent' && sub === 'accept') {
  if (!values.reason) { console.error('--reason is required'); process.exit(1); }
  const tokenFile = join(dataDir, 'control.token');
  if (!existsSync(tokenFile)) { console.error('No headless engine is running for this data directory (control.token missing). With the desktop app, consent in the app.'); process.exit(1); }
  const token = readFileSync(tokenFile, 'utf8').trim();
  const notice = JSON.parse((await controlGet('/api/v2/consent/notice')).text || '{}');
  const choices = Object.fromEntries((notice.items ?? []).map((i: { id: string }) => [i.id, true]));
  const r = await controlCall('/api/v2/consent', { choices, reason: values.reason, notice_version: notice.version }, token);
  if (r.status === 200) console.log(`accepted notice ${notice.version} on behalf of the service account`);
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
} else if (cmd === 'sandbox' && sub === 'run') {
  if (!childArgv.length) { console.error('usage: cortextrace sandbox run [--profile P] [--project DIR] -- <command> [args]'); process.exit(1); }
  const { runSandboxed, SandboxUnavailable } = await import('./sandbox/run.ts');
  const { PROFILES, mergeBack } = await import('./sandbox/sandbox.ts');
  const { mkdtempSync, rmSync } = await import('node:fs');
  const { tmpdir, homedir } = await import('node:os');
  const { createInterface } = await import('node:readline/promises');
  const cfg = new ConfigStore(dataDir).current;
  const profile = (values.profile ?? cfg.sandbox.default_profile) as (typeof PROFILES)[number];
  if (!PROFILES.includes(profile)) { console.error(`profile must be one of ${PROFILES.join(', ')}`); process.exit(1); }
  const project = values.project ?? process.cwd();
  const tokenFile = join(dataDir, 'tokens.json');
  const tokens = existsSync(tokenFile) ? JSON.parse(readFileSync(tokenFile, 'utf8')) : null;
  const api = `http://127.0.0.1:${cfg.api.port}`;
  let sess = null as { session_id: string; token: string; proxy: string } | null;
  if (tokens && !(process.platform === 'win32' && profile !== 'relaxed')) { // AppContainers cannot reach the loopback proxy
    const open = await fetch(`${api}/api/v2/egress/sessions`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify({ agent_type: values.agent ?? 'custom' }) }).catch(() => null);
    if (open?.ok) sess = (await open.json()) as { session_id: string; token: string; proxy: string };
  }
  let proxyUrl: string | null = null;
  if (sess) { const u = new URL(sess.proxy); u.username = 'cortextrace'; u.password = sess.token; proxyUrl = u.toString().replace(/\/$/, ''); }
  const runDir = mkdtempSync(join(tmpdir(), 'cortextrace-sandbox-'));
  try {
    const run = runSandboxed({ profile, command: childArgv, project, home: homedir(), runDir, proxyUrl, stdio: 'inherit' });
    console.error(`cortextrace: sandbox ${run.spec.mechanism}, profile ${profile}, network ${run.spec.network}${proxyUrl ? '' : ' (no egress proxy session)'}`);
    for (const n of run.spec.notes) console.error(`  note: ${n}`);
    for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => run.child.kill(sig));
    const { code, changes } = await run.done;
    let applied = 0;
    if (profile === 'strict' && changes.length) {
      console.error(`\nThe agent changed ${changes.length} file(s) in its copy. Choose what to merge into ${project}:`);
      const rl = createInterface({ input: process.stdin, output: process.stderr });
      const accepted: string[] = [];
      for (const c of changes) { const a = (await rl.question(`  ${c.change.padEnd(8)} ${c.path}  apply? [y/N] `)).trim().toLowerCase(); if (a === 'y' || a === 'yes') accepted.push(c.path); }
      rl.close();
      const r = mergeBack(project, run.spec.workDir, accepted);
      applied = r.applied.length;
      console.error(`merged ${r.applied.length} file(s), left ${changes.length - r.applied.length} out`);
    }
    const ctl = join(dataDir, 'control.token');
    if (existsSync(ctl)) await controlCall('/api/v2/control/sandbox/record', { profile, project, mechanism: run.spec.mechanism, exit_code: code, changed: changes.length, applied }, readFileSync(ctl, 'utf8').trim());
    process.exitCode = code;
  } catch (e) {
    console.error(e instanceof SandboxUnavailable ? (e as Error).message : `sandbox failed: ${(e as Error).message}`);
    process.exitCode = 1; // fail closed: nothing was started
  } finally {
    if (sess && tokens) await fetch(`${api}/api/v2/egress/sessions/${encodeURIComponent(sess.session_id)}/close`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify({ token: sess.token }) }).catch(() => {});
    rmSync(runDir, { recursive: true, force: true });
  }
} else if ((cmd === 'rollback' && sub) || (cmd === 'canaries' && (sub === 'deploy' || sub === 'retire')) || (cmd === 'offline' && sub === 'import' && arg)) {
  if (!values.reason) { console.error('--reason is required'); process.exit(1); }
  const tokenFile = join(dataDir, 'control.token');
  if (!existsSync(tokenFile)) { console.error('No headless engine is running for this data directory (control.token missing). With the desktop app, use the app.'); process.exit(1); }
  let path: string, payload: Record<string, unknown>;
  if (cmd === 'rollback') {
    path = `/api/v2/control/sessions/${encodeURIComponent(sub!)}/rollback`;
    payload = { scope: values.scope ?? 'session', reason: values.reason, dry_run: values['dry-run'], ...(values.point ? { point: Number(values.point) } : {}), ...(values.files ? { files: values.files.split(',') } : {}) };
  } else if (cmd === 'canaries') { path = `/api/v2/control/canaries/${sub}`; payload = { reason: values.reason }; }
  else { path = '/api/v2/control/offline/import'; payload = { bundle: readFileSync(arg!, 'utf8'), reason: values.reason }; }
  const r = await controlCall(path, payload, readFileSync(tokenFile, 'utf8').trim());
  if (r.status === 200) console.log(r.text);
  else { console.error(`failed (${r.status || 'no connection'}): ${errorText(r.text)}`); process.exitCode = 1; }
} else if (cmd === 'native-host') {
  // Chrome, Edge and Firefox native messaging: 4-byte length frames on stdin and stdout. Only the reported fields are forwarded.
  const { decodeNative, encodeNative } = await import('./detection/browser.ts');
  const cfg = new ConfigStore(dataDir).current;
  const tokens = JSON.parse(readFileSync(join(dataDir, 'tokens.json'), 'utf8'));
  let rest: Buffer<ArrayBufferLike> = Buffer.alloc(0);
  for await (const chunk of process.stdin) {
    const d = decodeNative(Buffer.concat([rest, chunk as Buffer]));
    rest = d.rest;
    for (const m of d.messages as Record<string, unknown>[]) {
      const body = { url_host: m.url_host, action: m.action, field_types: m.field_types, browser: m.browser, automated: m.automated };
      const res = await fetch(`http://127.0.0.1:${cfg.api.port}/api/v2/browser/actions`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify(body) }).catch(() => null);
      // fail closed on sensitive hosts is the extension's job when this host is unreachable; here report the outcome
      process.stdout.write(encodeNative(res?.ok ? { id: m.id, ...(await res.json() as object) } : { id: m.id, allow: false, reason: 'cortextrace is not reachable' }));
    }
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

/** GET on the read router over the user-only socket (API token from tokens.json). */
function controlGet(path: string) {
  const { api } = JSON.parse(readFileSync(join(dataDir, 'tokens.json'), 'utf8')) as { api: string };
  return new Promise<{ status: number; text: string }>((resolve) => {
    const r = request({ socketPath: socketPath(dataDir), path, method: 'GET', headers: { authorization: `Bearer ${api}` } }, (m) => {
      let t = '';
      m.on('data', (c) => (t += c));
      m.on('end', () => resolve({ status: m.statusCode ?? 0, text: t }));
    });
    r.on('error', (e) => resolve({ status: 0, text: e.message }));
    r.end();
  });
}

function errorText(t: string) {
  try { return JSON.parse(t).error?.message ?? t; } catch { return t; }
}
