import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, connect } from 'node:tls';
import { existsSync, readFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { LocalCa, nameConstraintsDer, type Sealer } from '../src/egress/ca.ts';
import { tempDir } from './helpers.ts';
import { writeSecretFile } from '../src/core/engine.ts';

const xorSealer: Sealer = { backend: 'test', seal: (b) => Buffer.from(b.map((x) => x ^ 0x5a)), unseal: (b) => Buffer.from(b.map((x) => x ^ 0x5a)) };

async function handshake(ca: string, servername: string, leaf: { key: string; cert: string }) {
  const srv = createServer({ key: leaf.key, cert: leaf.cert }, (s) => s.end());
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  try {
    return await new Promise<string>((resolve) => {
      const c = connect({ host: '127.0.0.1', port: (srv.address() as AddressInfo).port, servername, ca }, () => { c.end(); resolve('ok'); });
      c.on('error', (e) => resolve(e.message));
    });
  } finally { srv.close(); }
}

test('item 8: CA Name Constraints: leaves only for allowlisted hosts; a forged leaf for another host fails TLS verification', async () => {
  const { dir, cleanup } = tempDir();
  try {
    const ca = new LocalCa(dir, { sealer: xorSealer, writeSecret: writeSecretFile });
    const info = await ca.ensure(['api.anthropic.com', 'api.openai.com']);
    assert.equal(info.key_storage, 'safe_storage');
    const pem = readFileSync(ca.certFile, 'utf8');
    assert.equal(await handshake(pem, 'api.anthropic.com', await ca.leaf('api.anthropic.com')), 'ok');
    await assert.rejects(() => ca.leaf('evil.example.com'), /not on the redaction host allowlist/);
    // even with the CA key, a certificate for a host outside the permitted subtrees is refused by the TLS client
    const forged = await ca.sign('evil.example.com');
    assert.match(await handshake(pem, 'evil.example.com', forged), /PERMITTED|SUBTREE|NAME_CONSTRAINT|subtree/i);
    assert.ok(!readFileSync(`${ca.dir}/ca-key.sealed`).toString('latin1').includes('PRIVATE KEY'), 'key is sealed, not plain PEM');
    // reload from disk keeps the same CA; a changed host list makes a new one
    const again = new LocalCa(dir, { sealer: xorSealer, writeSecret: writeSecretFile });
    assert.equal((await again.ensure(['api.openai.com', 'api.anthropic.com'])).sha256, info.sha256);
    assert.notEqual((await again.ensure(['api.openai.com'])).sha256, info.sha256);
    assert.deepEqual(Object.keys(again.childEnv()).sort(), ['CURL_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS', 'REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE']);
    assert.ok(readFileSync(again.bundleFile, 'utf8').split('BEGIN CERTIFICATE').length > 50, 'bundle keeps the system roots');
    again.remove();
    assert.ok(!existsSync(again.dir), 'uninstall removes the CA');
  } finally { cleanup(); }
});

test('item 8: headless CA key goes to the ACL\'d 0600 file with a visible warning when there is no sealer', async () => {
  const { dir, cleanup } = tempDir();
  try {
    const ca = new LocalCa(dir, { sealer: null, warning: 'safeStorage uses basic_text', writeSecret: writeSecretFile });
    const info = await ca.ensure(['api.anthropic.com']);
    assert.equal(info.key_storage, 'file');
    assert.equal(info.warning, 'safeStorage uses basic_text');
    assert.ok(existsSync(`${ca.dir}/ca-key.pem`));
  } finally { cleanup(); }
});

test('item 8: NameConstraints DER layout', () => {
  const d = nameConstraintsDer(['a.io']);
  assert.equal(d[0], 0x30);
  assert.ok(d.includes(Buffer.from([0x82, 4, ...Buffer.from('a.io')])));
});
