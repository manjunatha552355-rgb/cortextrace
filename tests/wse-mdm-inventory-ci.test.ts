import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createMdm, deployPackages, windowsInstallScript } from '../src/integrations/mdm.ts';
import { classify, scan, type Probe } from '../src/integrations/inventory.ts';
import { request as httpsRequest } from 'node:https';
import { createIssuingCa, createRootCa, issueServerCert } from '../src/fleet/pki.ts';
import { admissionReview, admissionServer, ciIdentity, issueIngestToken, listWorkloads, parseDockerEvent, runCi, tokenExchange, verifyIngestToken } from '../src/integrations/ci.ts';
import { b64url } from '../src/integrations/net.ts';
import { ChangeRefused } from '../src/core/config.ts';
import { fakeVendor, creds } from './wse-helpers.ts';
import { tempDir, withEngine } from './helpers.ts';

const admin = { actor: { type: 'user' as const, id: 'ana', role: 'admin', via: 'desktop' }, reason: 'rollout wave 1' };
const viewer = { actor: { type: 'user' as const, id: 'vic', role: 'viewer', via: 'desktop' }, reason: 'x' };
const PKG = { os: 'windows' as const, package_url: 'https://dl.acme.test/cortextrace.msi', package_sha256: 'a'.repeat(64), settings: { SERVER_URL: 'https://fleet.acme.test', MODE: 'managed' }, enrolment_token_ref: 'env:ENROL' as const, target_groups: ['grp-1'] };
const C = creds({ 'env:INTUNE': 'in-secret', 'env:JAMF': 'jamf-secret', 'env:KANDJI': 'kandji-token', 'env:ENROL': 'enrol-secret-token' });

test('item 49: Intune, Jamf and Kandji connectors read inventory and compliance; read-only by default', async () => {
  const v = await fakeVendor((r) => {
    if (r.host === 'login.microsoftonline.com') return { json: { access_token: 'gt', expires_in: 3600 } };
    if (r.host === 'graph.microsoft.com' && r.path.includes('/managedDevices?')) return { json: { value: [{ id: 'i1', serialNumber: 'C02ABC', deviceName: 'ANA-LAPTOP', operatingSystem: 'Windows', osVersion: '11', userPrincipalName: 'Ana@acme.test', complianceState: 'noncompliant', lastSyncDateTime: '2026-11-20T10:00:00Z' }] } };
    if (r.host === 'jamf.acme.test' && r.path === '/api/oauth/token') return { json: { access_token: 'jt', expires_in: 600 } };
    if (r.host === 'jamf.acme.test') return { json: { totalCount: 1, results: [{ id: '7', general: { name: 'ana-mac', lastContactTime: '2026-11-21T10:00:00Z', remoteManagement: { managed: true } }, hardware: { serialNumber: 'C02ABC' }, operatingSystem: { version: '15.1' }, userAndLocation: { email: 'ana@acme.test' } }] } };
    if (r.host === 'acme.api.kandji.test') return { json: [{ device_id: 'k1', serial_number: 'K999', device_name: 'bob-mac', platform: 'Mac', os_version: '15', user: { email: 'bob@acme.test' }, blueprint_compliant: true, mdm_enabled: true, last_check_in: '2026-11-22T10:00:00Z' }] };
    return undefined;
  });
  try {
    const d = { fetch: v.fetch, credentials: C };
    const intune = createMdm({ type: 'intune', tenant_id: 't', client_id: 'c', credential_ref: 'env:INTUNE', write_scopes: false }, d);
    assert.equal((await intune.test()).ok, true);
    const dev = (await intune.listDevices()).items[0]!;
    assert.deepEqual([dev.os, dev.compliant, dev.owner_email, dev.serial], ['windows', false, 'ana@acme.test', 'C02ABC']);
    await assert.rejects(intune.deployPackage(PKG), /read-only/);
    await assert.rejects(intune.wipe!('i1'), /read-only/);
    const jamf = createMdm({ type: 'jamf', url: 'https://jamf.acme.test', client_id: 'cid', credential_ref: 'env:JAMF', write_scopes: false }, d);
    assert.equal((await jamf.listDevices()).items[0]!.os, 'macos');
    const k = createMdm({ type: 'kandji', api_url: 'https://acme.api.kandji.test', credential_ref: 'env:KANDJI', write_scopes: true }, d);
    const kd = (await k.listDevices()).items[0]!;
    assert.deepEqual([kd.os, kd.compliant], ['macos', true]);
    await assert.rejects(k.deployPackage(PKG), /console/);
  } finally { await v.close(); }
});

test('item 49: a device enrolled in two MDMs is one row by serial; sync marks status; deployment needs admin, reason and step-up and never logs the token', async () => {
  const scripts: any[] = [];
  const v = await fakeVendor((r) => {
    if (r.host === 'login.microsoftonline.com') return { json: { access_token: 'gt', expires_in: 3600 } };
    if (r.host === 'graph.microsoft.com' && r.path.includes('/managedDevices?')) return { json: { value: [{ id: 'i1', serialNumber: 'C02ABC', deviceName: 'ANA', operatingSystem: 'Windows', osVersion: '11', complianceState: 'compliant', lastSyncDateTime: '2026-11-01T00:00:00Z' }] } };
    if (r.host === 'graph.microsoft.com' && r.path.endsWith('/deviceManagementScripts')) { scripts.push(JSON.parse(r.body)); return { json: { id: 'script-1' } }; }
    if (r.host === 'graph.microsoft.com' && r.path.endsWith('/assign')) return { status: 204 };
    if (r.host === 'jamf.acme.test' && r.path === '/api/oauth/token') return { json: { access_token: 'jt', expires_in: 600 } };
    if (r.host === 'jamf.acme.test') return { json: { totalCount: 1, results: [{ id: '7', general: { name: 'ana-mac', lastContactTime: '2026-11-21T10:00:00Z' }, hardware: { serialNumber: 'c02abc' }, operatingSystem: { version: '15' } }] } };
    return undefined;
  });
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch; e.connectors.deps.credentials = C;
    const a = e.connectors.store.save('mdm', { name: 'Intune', config: { type: 'intune', tenant_id: 't', client_id: 'c', credential_ref: 'env:INTUNE', write_scopes: false } }, admin);
    const b = e.connectors.store.save('mdm', { name: 'Jamf', config: { type: 'jamf', url: 'https://jamf.acme.test', client_id: 'cid', credential_ref: 'env:JAMF', write_scopes: false } }, admin);
    await e.connectors.mdm.syncAll();
    const devs = e.connectors.mdm.devices();
    assert.equal(devs.length, 1);
    assert.equal(devs[0].connector_id, b.id); // most recent check-in wins
    assert.equal(devs[0].compliant, true);
    assert.equal(e.connectors.store.get(a.id)!.status, 'ok');
    // write scopes are a privilege raise
    assert.throws(() => e.connectors.store.save('mdm', { id: a.id, name: 'Intune', config: { type: 'intune', tenant_id: 't', client_id: 'c', credential_ref: 'env:INTUNE', write_scopes: true } }, viewer), ChangeRefused);
    e.connectors.store.save('mdm', { id: a.id, name: 'Intune', config: { type: 'intune', tenant_id: 't', client_id: 'c', credential_ref: 'env:INTUNE', write_scopes: true } }, admin);
    const ctx = { ...admin, stepUp: true };
    await assert.rejects(e.connectors.deployViaMdm(a.id, PKG, { ...ctx, actor: viewer.actor }), /admin_required/);
    await assert.rejects(e.connectors.deployViaMdm(a.id, PKG, { ...ctx, reason: '' }), /reason_required/);
    await assert.rejects(e.connectors.deployViaMdm(a.id, PKG, { ...ctx, stepUp: false }), /step_up_required/);
    assert.equal(scripts.length, 0);
    assert.deepEqual(await e.connectors.deployViaMdm(a.id, PKG, ctx), { deployment_id: 'script-1' });
    const script = Buffer.from(scripts[0].scriptContent, 'base64').toString();
    assert.match(script, /Get-FileHash/);
    assert.match(script, new RegExp('a'.repeat(64)));
    assert.match(script, /managed\.json.*"server_url":"https:\/\/fleet\.acme\.test"/);
    const audit = JSON.stringify(e.audit.list({}).entries);
    assert.match(audit, /mdm\.deploy_refused/);
    assert.match(audit, /mdm\.deployed/);
    assert.doesNotMatch(audit, /enrol-secret-token/);
  });
  await v.close();
});

test('item 49: deployment templates carry the tenant URL, the managed preferences domain and the approvals; plain http is refused', () => {
  const t = deployPackages({ server_url: 'https://fleet.acme.test', mode: 'managed', enrol_token: 'TOK123', team_id: 'ABCDE12345' });
  assert.match(t.windows.msi_command, /"server_url":"https:\/\/fleet\.acme\.test"[\s\S]*'TOK123'[\s\S]*msiexec/); // the scripts themselves are run in fleet-enrol.test.ts
  assert.match(t.macos.mobileconfig, /io\.cortextrace\.agent/);
  assert.match(t.macos.mobileconfig, /EndpointSecurityExtension/);
  assert.match(t.macos.mobileconfig, /SystemPolicyAllFiles/);
  assert.match(t.macos.mobileconfig, /ABCDE12345/);
  assert.match(t.linux.ansible, /managed\.json/);
  assert.match(t.linux.puppet, /managed\.json/);
  assert.equal(t.approvals_checklist.length, 3);
  assert.throws(() => deployPackages({ server_url: 'http://fleet.acme.test', mode: 'managed' }), /https/);
  assert.doesNotMatch(windowsInstallScript(PKG, "to'k\"en"), /to'k"en/); // quotes are neutralised in the generated script
});

test('item 49: settings pushed by device management are shown as managed and cannot be changed locally', async () => {
  const t = tempDir('ct-managed-');
  const f = join(t.dir, 'managed.json');
  writeFileSync(f, JSON.stringify({ egress: { mode: 'enforce' }, notify: { console_url: 'https://console.acme.test' } }));
  try {
    await withEngine(async (e) => {
      assert.equal(e.cfg().egress.mode, 'enforce');
      assert.deepEqual(e.config.managedKeys().sort(), ['egress.mode', 'notify.console_url']);
      assert.throws(() => e.config.update({ egress: { mode: 'learn' } }, admin), /managed_setting_locked/);
      assert.equal(e.cfg().egress.mode, 'enforce');
      e.config.update({ egress: { block_doh: true } }, admin); // not managed: fine
      assert.equal(e.config.update({ egress: { mode: 'enforce' } }, admin).egress.mode, 'enforce'); // same value is not a change
    }, { managedConfig: f });
  } finally { t.cleanup(); }
});

// ---------- item 50 ----------
const mem = (os: Probe['os'], files: Record<string, string>, extra: Partial<Probe> = {}, outs: Record<string, string> = {}): Probe => {
  const dirs = new Map<string, Set<string>>();
  for (const p of Object.keys(files)) { const parts = p.split('/'); for (let i = 1; i < parts.length; i++) { const d = parts.slice(0, i).join('/') || '/'; dirs.set(d, (dirs.get(d) ?? new Set()).add(parts[i]!)); } }
  return { os, home: '/home/u', env: { PATH: '/usr/bin:/home/u/bin', VIRTUAL_ENV: '/home/u/venv' }, readDir: (p) => [...(dirs.get(p) ?? [])], readText: (p) => files[p] ?? null, exists: (p) => p in files || dirs.has(p), dirSize: () => 4096, exec: async (c, a) => outs[`${c} ${a[0]}`] ?? '', ...extra };
};
const names = (xs: { kind: string; name: string }[]) => xs.map((x) => `${x.kind}:${x.name}`).sort();
const catalogue = async (p: Probe) => names((await scan(p)).found.filter((f) => classify(f.name, f.kind)));

test('item 50: fixture devices produce the expected AI inventory on Linux, macOS and Windows', async () => {
  const linux = mem('linux', {
    '/home/u/.vscode/extensions/github.copilot-1.2.3/package.json': '{}', '/home/u/.vscode/extensions/ms-python.python-2024.1.0/package.json': '{}',
    '/usr/bin/claude': '', '/usr/bin/ollama': '', '/usr/bin/git': '',
    '/home/u/.ollama/models/manifests/registry.ollama.ai/library/llama3/8b': '{}',
    '/home/u/.cache/huggingface/hub/models--mistralai--Mistral-7B/refs/main': 'x',
    '/home/u/venv/lib/python3.12/site-packages/openai-1.50.0.dist-info/METADATA': '', '/home/u/venv/lib/python3.12/site-packages/requests-2.0.0.dist-info/METADATA': '',
    '/home/u/.config/google-chrome/Default/Extensions/abc/1.0/manifest.json': JSON.stringify({ name: 'Grammarly: Grammar Checker', version: '14.1' }),
    '/home/u/.config/google-chrome/Default/Extensions/def/1.0/manifest.json': JSON.stringify({ name: 'Dark Reader', version: '4.9' }),
  }, {}, { 'dpkg-query -W': 'ollama|0.3\ncode|1.90\nchatgpt-desktop|1.0\ncoreutils|9.0\n' });
  assert.deepEqual(await catalogue(linux), names([
    { kind: 'app', name: 'chatgpt-desktop' }, { kind: 'app', name: 'ollama' }, { kind: 'browser_extension', name: 'Grammarly: Grammar Checker' }, { kind: 'cli', name: 'claude' }, { kind: 'cli', name: 'ollama' },
    { kind: 'ide_extension', name: 'github.copilot' }, { kind: 'model', name: 'huggingface:mistralai/Mistral-7B' }, { kind: 'model', name: 'ollama:llama3:8b' }, { kind: 'model_runtime', name: 'Ollama' }, { kind: 'package', name: 'py:openai' },
  ]));
  const mac = mem('macos', {
    '/Applications/ChatGPT.app/Contents/Info.plist': '<dict><key>CFBundleIdentifier</key><string>com.openai.chat</string><key>CFBundleShortVersionString</key><string>1.2024</string></dict>',
    '/Applications/Safari.app/Contents/Info.plist': '<dict><key>CFBundleIdentifier</key><string>com.apple.Safari</string></dict>',
    '/Applications/Otter.app/Contents/Info.plist': '<dict><key>CFBundleIdentifier</key><string>ai.otter</string></dict>',
  });
  assert.deepEqual(await catalogue(mac), names([{ kind: 'app', name: 'ChatGPT (com.openai.chat)' }, { kind: 'app', name: 'Otter (ai.otter)' }]));
  const win = mem('windows', {}, { env: { PATH: 'C:\\tools', VIRTUAL_ENV: '' } }, {
    'reg query': 'HKEY\\X\\A\n    DisplayName    REG_SZ    Cursor\n    DisplayVersion    REG_SZ    0.45\n\nHKEY\\X\\B\n    DisplayName    REG_SZ    7-Zip\n    DisplayVersion    REG_SZ    24\n\nHKEY\\X\\C\n    DisplayName    REG_SZ    Acme Writing AI Assistant\n',
    'powershell -NoProfile': 'Microsoft.Copilot|1.0\nMicrosoft.Paint|11.0\n',
  });
  const w = await catalogue(win);
  assert.ok(w.includes('app:Cursor') && w.includes('app:Acme Writing AI Assistant') && w.includes('app:Microsoft.Copilot'));
  assert.ok(!w.some((x) => /7-Zip|Paint/.test(x)));
  assert.equal(classify('Acme Writing AI Assistant', 'app')!.ai, 'possible'); // heuristic, listed as possible AI
  assert.equal(classify('Cursor', 'app')!.ai, 'known');
});

test('item 50: the engine scan stores metadata only, keeps approvals across scans, and approving or unblocking is governed and audited', async () => {
  const p = mem('linux', { '/usr/bin/claude': '', '/home/u/.vscode/extensions/github.copilot-1.2.3/package.json': '{}' }, {}, { 'dpkg-query -W': 'chatgpt-desktop|1.0\n' });
  await withEngine(async (e) => {
    (e.connectors.inventory as any).h.probe = () => p;
    const r = await e.connectors.inventory.scanDevice();
    assert.equal(r.items, 3);
    const items = e.connectors.inventory.list();
    assert.ok(items.every((i) => i.device_id === e.deviceId && i.approval === 'unreviewed'));
    assert.equal(e.connectors.inventory.shadow()[0]!.count, 3);
    e.connectors.inventory.setApproval(e.deviceId, 'cli', 'claude', 'approved', admin);
    await e.connectors.inventory.scanDevice();
    assert.equal(e.connectors.inventory.list({ approved: 'approved' }).length, 1);
    assert.equal(e.connectors.inventory.shadow()[0]!.count, 2);
    const blocked = e.connectors.inventory.setApproval(e.deviceId, 'app', 'chatgpt-desktop', 'blocked', admin);
    assert.equal(blocked.enforced, false);
    assert.throws(() => e.connectors.inventory.setApproval(e.deviceId, 'app', 'chatgpt-desktop', 'approved', viewer), ChangeRefused);
    e.connectors.inventory.setApproval(e.deviceId, 'app', 'chatgpt-desktop', 'approved', admin);
    assert.match(JSON.stringify(e.audit.list({}).entries), /inventory\.blocked/);
    // posture counts unreviewed MCP servers
    e.store.db.prepare(`INSERT INTO wse_inventory_items (device_id,kind,name,vendor,version,category,ai,approval,path,first_seen,last_seen) VALUES ('d','mcp_server','github',NULL,NULL,'other','known','unreviewed',NULL,1,1)`).run();
    e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'claude-code', session_id: 's', payload: { command: 'echo' } }]);
    await e.flush();
    assert.ok(e.connectors.posture.compute().factors.some((f) => f.id === 'unapproved_mcp'));
  });
});

// ---------- item 22 ----------
const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwks = { keys: [{ ...rsa.publicKey.export({ format: 'jwk' }), kid: 'k1' }] };
const oidc = (claims: Record<string, unknown>) => { const h = b64url(JSON.stringify({ alg: 'RS256', kid: 'k1' })), p = b64url(JSON.stringify(claims)); return `${h}.${p}.${b64url(createSign('RSA-SHA256').update(`${h}.${p}`).sign(rsa.privateKey))}`; };
const xc = (over: object = {}) => ({ secret: 's3cret', audience: 'https://fleet.acme.test', allowed_repos: ['acme/*'], jwks: async () => jwks, ...over });
const gh = (over: object = {}) => ({ iss: 'https://token.actions.githubusercontent.com', aud: 'https://fleet.acme.test', exp: Math.floor(Date.now() / 1000) + 300, repository: 'acme/payments', run_id: '42', sub: 'repo:acme/payments:ref:refs/heads/main', ...over });

test('item 22: the CI provider OIDC token is exchanged for a short-lived ingest credential scoped to the enrolled repo', async () => {
  const ok = await tokenExchange({ provider: 'github', token: oidc(gh()) }, xc()) as any;
  assert.equal(ok.expires_in, 900);
  assert.equal(ok.workload.repo, 'acme/payments');
  const claims = verifyIngestToken('s3cret', ok.ingest_token)!;
  assert.equal(claims.repo, 'acme/payments');
  assert.equal(verifyIngestToken('other', ok.ingest_token), null);
  assert.equal(verifyIngestToken('s3cret', ok.ingest_token, Date.now() + 16 * 60_000), null); // expires
  assert.equal(verifyIngestToken('s3cret', ok.ingest_token.slice(0, -2) + 'xx'), null);
  assert.equal(verifyIngestToken('s3cret', issueIngestToken('s3cret', ok.workload, 900, Date.now() - 2_000_000)), null);
  for (const [bad, status] of [[oidc(gh({ aud: 'other' })), 401], [oidc(gh({ exp: 1 })), 401], [oidc(gh({ iss: 'https://evil' })), 401], [oidc(gh({ repository: 'rival/app' })), 403], ['a.b.c', 401]] as const) {
    assert.equal(((await tokenExchange({ provider: 'github', token: bad }, xc())) as any).status, status);
  }
  assert.equal(((await tokenExchange({ provider: 'github', token: oidc(gh()) }, xc({ allowed_repos: [] }))) as any).status, 403); // nothing enrolled: fail closed
  assert.equal(((await tokenExchange({ provider: 'gitlab', token: oidc(gh()) }, xc())) as any).status, 400);
  const gl = await tokenExchange({ provider: 'gitlab', token: oidc({ iss: 'https://gitlab.acme.test', aud: 'https://fleet.acme.test', exp: Math.floor(Date.now() / 1000) + 60, project_path: 'acme/api', pipeline_id: '9', sub: 'project_path:acme/api' }) }, xc({ gitlab_issuers: ['https://gitlab.acme.test'] })) as any;
  assert.equal(gl.workload.repo, 'acme/api');
});

test('item 22: an ingest token whose signature is re-encoded non-canonically is refused', () => {
  // Root cause of a 1-in-1024 gate failure: base64url decoding ignores the unused low bits of the last character, so a token
  // edited only there decoded to the same signature bytes and verified. The canonical text must match exactly.
  const tok = issueIngestToken('s3cret', { provider: 'github', repo: 'acme/payments', run_id: '42', sub: 'x' }, 900);
  const sig = tok.slice(tok.lastIndexOf('.') + 1);
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const i = abc.indexOf(sig.at(-1)!);
  const alt = sig.slice(0, -1) + abc[(i & ~3) | ((i + 1) & 3)];
  assert.notEqual(alt, sig);
  assert.deepEqual(Buffer.from(alt, 'base64url'), Buffer.from(sig, 'base64url')); // same bytes, different text
  assert.ok(verifyIngestToken('s3cret', tok));
  assert.equal(verifyIngestToken('s3cret', tok.slice(0, -sig.length) + alt), null);
});

test('item 22: workload identity from CI environments, Docker events and Kubernetes admission', () => {
  assert.deepEqual(ciIdentity({ GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'acme/payments', GITHUB_RUN_ID: '42', GITHUB_SERVER_URL: 'https://github.com', GITHUB_JOB: 'build' }).job_url, 'https://github.com/acme/payments/actions/runs/42');
  assert.equal(ciIdentity({ GITLAB_CI: 'true', CI_PROJECT_PATH: 'acme/api', CI_JOB_ID: '7', CI_JOB_URL: 'https://gitlab.acme.test/j/7' }).provider, 'gitlab');
  const w = parseDockerEvent(JSON.stringify({ Type: 'container', Action: 'start', from: 'ghcr.io/acme/agent@sha256:' + 'b'.repeat(64), Actor: { ID: 'abcdef1234567890', Attributes: { 'com.docker.compose.project': 'agents' } } }))!;
  assert.deepEqual([w.kind, w.workload_id, w.repo, w.image_digest!.length], ['container', 'container:abcdef123456', 'agents', 71]);
  assert.equal(parseDockerEvent('{"Type":"image","Action":"pull"}'), null);
  const pod = (o: any) => ({ request: { uid: 'u1', object: { metadata: { labels: { app: 'x' } }, spec: { containers: [o] } } } });
  const cfg = { blocked_images: ['docker.io/evil/*'], blocked_mcp: ['evil-mcp'], namespaceLabels: {} as Record<string, string> };
  const labelled = admissionReview(pod({ name: 'a', image: 'ghcr.io/acme/runner', command: ['claude', '--print'] }), cfg).response;
  assert.equal(labelled.allowed, true);
  assert.match(Buffer.from(labelled.patch!, 'base64').toString(), /cortextrace~1agent.*claude-code/);
  assert.equal(admissionReview(pod({ name: 'a', image: 'docker.io/evil/thing' }), cfg).response.allowed, false);
  assert.equal(admissionReview(pod({ name: 'a', image: 'x', args: ['--server', 'evil-mcp'] }), cfg).response.allowed, false);
  assert.equal(admissionReview(pod({ name: 'a', image: 'nginx' }), cfg).response.patch, undefined);
  // internal errors: fail open, except in namespaces labelled cortextrace/enforce=true
  assert.equal(admissionReview({ request: { uid: 'u' } }, cfg).response.allowed, true);
  assert.equal(admissionReview({ request: { uid: 'u' } }, { ...cfg, namespaceLabels: { 'cortextrace/enforce': 'true' } }).response.allowed, false);
});

test('item 22: the admission webhook labels everywhere, refuses only on /admit, and refuses when the block list is broken', async () => {
  const ca = await createIssuingCa(await createRootCa('t'), 't');
  const tls = await issueServerCert(ca, ['localhost']);
  let lists = () => ({ blocked_images: ['docker.io/evil/*'], blocked_mcp: [] as string[] });
  const srv = admissionServer({ ...tls, lists: () => lists() });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const post = (path: string, body: string) => new Promise<{ status: number; body: any }>((res, rej) => {
    const r = httpsRequest({ host: '127.0.0.1', port: (srv.address() as { port: number }).port, path, method: 'POST', rejectUnauthorized: false }, (m) => { let s = ''; m.on('data', (c) => (s += c)); m.on('end', () => res({ status: m.statusCode!, body: JSON.parse(s) })); });
    r.on('error', rej); r.end(body);
  });
  const pod = (image: string, command: string[] = []) => JSON.stringify({ request: { uid: 'u1', object: { metadata: {}, spec: { containers: [{ name: 'a', image, command }] } } } });
  try {
    const label = await post('/label?timeout=10s', pod('docker.io/evil/thing', ['claude']));
    assert.deepEqual([label.body.response.allowed, label.body.response.patchType], [true, 'JSONPatch'], '/label never refuses');
    const no = await post('/admit?timeout=10s', pod('docker.io/evil/thing'));
    assert.deepEqual([no.body.response.uid, no.body.response.allowed], ['u1', false]);
    const yes = await post('/admit', pod('ghcr.io/acme/x', ['claude']));
    assert.deepEqual([yes.body.response.allowed, yes.body.response.patch], [true, undefined], 'a validating webhook returns no patch');
    assert.equal((await post('/admit', '{"request":{"uid":"u2"}}')).body.response.allowed, false, 'a pod that cannot be read is refused');
    lists = () => { throw new Error('gone'); };
    assert.equal((await post('/admit', pod('nginx'))).status, 500, 'failurePolicy Fail turns this into a refusal');
    assert.equal((await post('/admit', 'x')).status, 400);
    assert.equal((await post('/other', '{}')).status, 404);
  } finally { srv.close(); srv.closeAllConnections(); }
});

test('item 22: cortextrace ci runs the command through the proxy, flushes, records the workload, and fails the job on a gate deny (configurable)', async () => {
  await withEngine(async (e) => {
    const env = { ...process.env, GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'acme/payments', GITHUB_RUN_ID: '99', GITHUB_JOB: 'test' } as Record<string, string>;
    const probe = `process.stdout.write(process.env.HTTPS_PROXY ? 'proxied' : 'direct')`;
    const ok = await runCi({ engine: e, command: ['node', '-e', probe], env, stdio: 'ignore', flushTimeoutS: 3 });
    assert.equal(ok.exit_code, 0);
    assert.equal(ok.flushed, true);
    assert.equal(ok.workload.repo, 'acme/payments');
    assert.equal((listWorkloads(e.store.db, 'ci_job') as any[])[0].run_id, '99');
    // a child failure is passed through
    assert.equal((await runCi({ engine: e, command: ['node', '-e', 'process.exit(7)'], env, stdio: 'ignore' })).exit_code, 7);
    // a deny during the job fails it (exit 3) when ci.fail_on_deny, and not when switched off
    e.config.update({ gate: { mode: 'enforce' } }, admin);
    const denyDuring = async (failOnDeny: boolean) => {
      const run = runCi({ engine: e, command: ['node', '-e', 'setTimeout(()=>{},600)'], env, stdio: 'ignore', failOnDeny });
      await new Promise((r) => setTimeout(r, 250));
      await e.gate.decide({ kind: 'command', target: 'rm -rf /', arguments: {}, agent_type: 'claude-code', session_id: 'ci-s', workspace: null, tool_name: null, classification: null, user_id: null, device_id: null } as any, { hold: false });
      return run;
    };
    const failed = await denyDuring(true);
    assert.equal(failed.denied >= 1, true);
    assert.equal(failed.exit_code, 3);
    assert.equal((await denyDuring(false)).exit_code, 0);
    assert.throws(() => e.config.update({ ci: { fail_on_deny: false } }, viewer), ChangeRefused);
  });
});
