// Joining a fleet (items 17 and 49): the install command the console shows, silent enrolment by device management, the
// server's own or the organisation's TLS certificate, and the deployment scripts, which are run and not only compared.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { connect } from 'node:tls';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { fixture, testDriver } from './wsc-fixture.ts';
import { tempDir, withEngine } from './helpers.ts';
import { enrolArgs } from '../src/main/enrol-args.ts';
import { FleetClient } from '../src/fleet/client.ts';
import { fleetDir } from '../src/fleet/link.ts';
import { deployPackages, macInstallScript, windowsInstallScript } from '../src/integrations/mdm.ts';
import { certFingerprint, createRootCa, issueServerCert } from '../src/fleet/pki.ts';
import { Db } from '../server/db.ts';
import { createFleetServer } from '../server/server.ts';
import { serverConfigSchema } from '../server/config.ts';

const DEV = { hostname: 'laptop', os: 'linux' as const, os_version: '6', arch: 'x64', hardware_serial_sha256: null, engine_version: '2.0.0', sensor_version: null };
const admin = { actor: { type: 'user' as const, id: 'os:alice', role: 'admin', via: 'desktop' }, reason: 'setup' };
const freePort = () => new Promise<number>((r) => { const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address() as { port: number }; s.close(() => r(port)); }); });
const until = async (what: string, f: () => unknown) => { for (let i = 0; i < 400; i++) { if (await f()) return; await new Promise((r) => setTimeout(r, 25)); } throw new Error(`timed out waiting for ${what}`); };

async function server(fn: (o: { url: string; sha: string; token: () => Promise<{ token: string; install_commands: Record<string, string> }> }) => Promise<void>) {
  const port = await freePort();
  const url = `https://127.0.0.1:${port}`;
  const fx = await fixture({ listen: { host: '127.0.0.1', port }, hostnames: ['localhost', '127.0.0.1'], public_url: url });
  const l = await fx.srv.listen();
  try {
    const owner = (await fx.user(fx.tenants.a, ['owner'], 'u_owner')).token;
    await fn({ url, sha: certFingerprint(fx.srv.pki.root.pem), token: async () => (await fx.api('POST', '/v2/enrolment-tokens', { token: owner, body: { tags: [], mode: 'managed', max_uses: 1, expires_at: fx.clock.now + 3600_000 } })).body });
  } finally { await l.close(); await fx.close(); }
}

test('item 17: the install command of the console works as it is: the desktop app reads it, pins the server by fingerprint and joins', async () => {
  await server(async ({ url, sha, token }) => {
    const { token: secret, install_commands: cmds } = await token();
    // a plain URL word followed by an option makes Electron refuse to start on Windows, so every value is --key=value
    for (const c of Object.values(cmds)) { assert.ok(c.includes(`--enrol --server=${url} --token=${secret} --ca-sha256=${sha}`), c); assert.doesNotMatch(c, /\shttps:/); }
    const argv = ['Cortextrace', '--allow-file-access-from-files', ...cmds.linux!.split(' ').slice(1)];
    const req = enrolArgs(argv, '/')!;
    assert.deepEqual(req, { server_url: url, token: secret, ca_sha256: sha });
    await withEngine(async (e, dir) => {
      e.start();
      await assert.rejects(e.enrol({ ...req, ca_sha256: 'a'.repeat(64) }, admin), /does not present the certificate/);
      await assert.rejects(e.enrol({ server_url: url, token: secret }, admin), /self-signed|unable to/i, 'an unknown authority is never trusted silently');
      assert.equal(FleetClient.enrolled(fleetDir(dir)), false);
      const r = await e.enrol(req, admin);
      assert.ok(r.device_id);
      assert.equal(e.cfg().fleet.server_url, url);
      await until('the link to be online', () => e.fleetLink?.agent.online);
      await assert.rejects(e.enrol(req, admin), /already connected/);
      assert.doesNotMatch(readFileSync(join(fleetDir(dir), 'fleet.json'), 'utf8') + JSON.stringify(e.audit.list({}).entries), new RegExp(secret), 'the token is never stored');
    });
  });
});

test('item 17: an incomplete or plain-http enrolment command is refused with a hint, and other starts ask for nothing', () => {
  assert.equal(enrolArgs(['Cortextrace', '--hidden'], '/'), null);
  assert.equal(enrolArgs(['Cortextrace'], '/'), null);
  for (const a of [['--enrol'], ['--enrol', '--server=https://x.test'], ['--enrol', '--server=http://x.test', '--token=t'], ['--enrol', '--server', '--token=t']]) assert.throws(() => enrolArgs(['Cortextrace', ...a], '/'), /fleet console/);
  assert.deepEqual(enrolArgs(['Cortextrace', '--enrol', '--server', 'https://x.test', '--token', 't'], '/'), { server_url: 'https://x.test', token: 't' });
});

test('item 49: device management enrols silently from managed.json, the used token is gone, and the server address is locked', async () => {
  await server(async ({ url, sha, token }) => {
    const t = tempDir('ct-mdm-');
    try {
      const secret = (await token()).token;
      const file = join(t.dir, 'enrol-token'), managed = join(t.dir, 'managed.json');
      writeFileSync(file, `${secret}\n`);
      writeFileSync(managed, JSON.stringify({ fleet: { server_url: url, enrolment_token_file: file, ca_sha256: sha } }));
      await withEngine(async (e) => {
        e.start();
        await until('silent enrolment', () => e.fleetLink?.agent.online);
        assert.ok(!existsSync(file) || readFileSync(file, 'utf8') === '');
        assert.throws(() => e.config.update({ fleet: { server_url: 'https://evil.test' } }, admin), /managed_setting_locked/);
      }, { managedConfig: managed });
      // not enrolled yet: a person cannot join another server than the one the organisation set
      await withEngine(async (e) => { await assert.rejects(e.enrol({ server_url: 'https://evil.test', token: 'x' }, admin), /managed_setting_locked/); }, { managedConfig: managed });
    } finally { t.cleanup(); }
  });
});

test('item 17: with the organisation\'s own TLS certificate devices enrol, stay connected, and survive a server restart', async () => {
  const t = tempDir('ct-owncert-');
  const corp = await createRootCa('Corp'), leaf = await issueServerCert(corp, ['127.0.0.1']);
  const cert = join(t.dir, 'tls.crt'), key = join(t.dir, 'tls.key');
  writeFileSync(cert, leaf.cert); writeFileSync(key, leaf.key);
  const db = new Db(await testDriver());
  await db.migrate();
  const kek = randomBytes(32), port = await freePort();
  const config = serverConfigSchema.parse({ public_url: `https://127.0.0.1:${port}`, hostnames: ['127.0.0.1'], data_dir: join(t.dir, 'data'), listen: { host: '127.0.0.1', port }, tls: { cert_file: cert, key_file: key }, storage: { object_store: { type: 'file', path: join(t.dir, 'blobs') } } });
  let close: { close(): Promise<void> } | null = null;
  try {
    const one = await createFleetServer({ config, db, kek });
    const { api_key } = await one.bootstrap();
    assert.equal((await one.bootstrap()).api_key, null);
    const l1 = close = await one.listen();
    const r = await one.app.handle({ method: 'POST', url: '/v2/enrolment-tokens', headers: { authorization: `Bearer ${api_key}`, 'content-type': 'application/json', 'idempotency-key': 'k'.repeat(20) }, body: Buffer.from(JSON.stringify({ tags: [], mode: 'managed', max_uses: 1, expires_at: Date.now() + 3600_000 })), client_cert_fingerprint: null, client_cert_authorized: false, remote: '127.0.0.1' });
    const made = JSON.parse(r.body!);
    assert.doesNotMatch(made.install_commands.linux, /ca-sha256/, 'the fingerprint of the built-in root would be wrong here');
    const c = await FleetClient.enrol(join(t.dir, 'dev'), { server_url: config.public_url, token: made.token, ca_pem: corp.pem, device: DEV });
    const hello = () => c.call('GET', '/v2/bundles/current').then((x) => x.status);
    const before = await hello();
    assert.equal(before, 404, 'known device, no bundle for it yet (401 would be an unknown certificate)');
    await l1.close();
    close = null;
    const two = await createFleetServer({ config, db, kek });
    const l2 = await two.listen();
    try { assert.equal(await hello(), before, 'the device certificate is still valid after a restart'); } finally { await l2.close(); await two.stop(); }
  } finally { await close?.close(); t.cleanup(); }
});

test('item 17: a server that runs for months replaces its TLS certificate without a restart', async () => {
  const t = tempDir('ct-tls-');
  const db = new Db(await testDriver());
  await db.migrate();
  const config = serverConfigSchema.parse({ public_url: 'https://127.0.0.1', hostnames: ['127.0.0.1'], data_dir: t.dir, listen: { host: '127.0.0.1', port: 0 }, storage: { object_store: { type: 'file', path: join(t.dir, 'blobs') } } });
  const srv = await createFleetServer({ config, db, kek: randomBytes(32), tlsRenewMs: 50 });
  const l = await srv.listen();
  const serial = () => new Promise<string>((res, rej) => { const s = connect({ host: '127.0.0.1', port: l.port, rejectUnauthorized: false }, () => { res(s.getPeerCertificate().serialNumber); s.destroy(); }); s.on('error', rej); });
  try { const first = await serial(); await until('a new certificate', async () => (await serial()) !== first); } finally { await l.close(); await srv.stop(); t.cleanup(); }
});

const PKG = { os: 'windows' as const, package_url: 'https://dl.acme.test/c.msi', package_sha256: 'a'.repeat(64), settings: { SERVER_URL: 'https://fleet.acme.test', MODE: 'managed', CA_FINGERPRINT: 'AB:'.repeat(31) + 'AB' }, enrolment_token_ref: 'env:E' as const, target_groups: ['g'] };
const WANT = (f: string) => ({ fleet: { server_url: 'https://fleet.acme.test', enrolment_token_file: f, ca_sha256: 'ab'.repeat(32) } });

test('item 49: the Windows deployment script parses and writes a managed.json the app reads', { skip: process.platform !== 'win32' && 'needs Windows PowerShell' }, () => {
  const t = tempDir('ct-ps-');
  try {
    const tpl = deployPackages({ server_url: 'https://fleet.acme.test', mode: 'managed', enrol_token: "t'k", ca_sha256: 'ab'.repeat(32) }).windows.msi_command;
    for (const [n, s] of [['a', tpl], ['b', windowsInstallScript(PKG, "t'k")]] as const) {
      // the two lines that write files are run in a scratch folder; the rest (icacls, registry, msiexec) is only parsed
      const f = join(t.dir, `${n}.ps1`), writes = s.split('\n').filter((l) => l.includes('WriteAllText')).join('\n');
      assert.equal(writes.split('\n').length, 2);
      writeFileSync(f, s);
      execFileSync('powershell.exe', ['-NoProfile', '-Command', `$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('${f}',[ref]$null,[ref]$e); if ($e.Count) { throw ($e | Out-String) }; $d='${t.dir}'\n${writes}`], { stdio: 'pipe' });
      assert.deepEqual(JSON.parse(readFileSync(join(t.dir, 'managed.json'), 'utf8')), WANT('C:\\ProgramData\\Cortextrace\\enrol-token'));
      assert.equal(readFileSync(join(t.dir, 'enrol-token'), 'utf8'), "t'k");
    }
  } finally { t.cleanup(); }
});

test('item 49: the macOS and Linux scripts are valid shell and write a managed.json the app reads; a personal installation joins nothing', () => {
  const p = deployPackages({ server_url: 'https://fleet.acme.test', mode: 'managed', enrol_token: "t'k", ca_sha256: 'ab'.repeat(32) });
  const sh = (s: string) => execFileSync('bash', ['-s'], { input: s, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  for (const [s, dir] of [[p.linux.deb, '/etc/cortextrace'], [p.linux.rpm, '/etc/cortextrace'], [p.macos.pkg_install, '/Library/Application Support/Cortextrace'], [macInstallScript(PKG, "t'k"), '/Library/Application Support/Cortextrace']] as const) {
    execFileSync('bash', ['-n', '-s'], { input: s });
    // what the script would write, printed instead
    const out = s.split('\n').filter((l) => l.startsWith("printf '%s'")).map((l) => sh(l.replace(/ > '.*$/, '')));
    assert.deepEqual(JSON.parse(out[0]!), WANT(`${dir}/enrol-token`));
    assert.equal(out[1], "t'k");
  }
  assert.deepEqual(JSON.parse(p.linux.managed_config), WANT('/etc/cortextrace/enrol-token'));
  const own = deployPackages({ server_url: 'https://fleet.acme.test', mode: 'personal' });
  assert.doesNotMatch(JSON.stringify([own.windows.msi_command, own.linux, own.macos.pkg_install]), /enrol-token|managed\.json/);
  for (const bad of ["https://x.test/'; echo x", 'https://x.test/$(id)', 'http://x.test']) assert.throws(() => deployPackages({ server_url: bad, mode: 'managed' }), /https/);
});
