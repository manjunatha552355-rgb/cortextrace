// WS-C: PKI and signed envelopes (items 17, 18).
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { createServer, request } from 'node:https';
import type { TLSSocket } from 'node:tls';
import { createRootCa, createIssuingCa, issueDeviceCert, issueServerCert, generateKeyPair, createCsr, exportPrivatePem, importKeyPair, certFingerprint } from '../src/fleet/pki.ts';
import { signEnvelope, openEnvelope, ed25519FromRaw, ed25519Raw } from '../src/fleet/envelope.ts';

test('pki: CSR to 30-day device certificate; mutual TLS 1.3 handshake works and TLS 1.2 is refused', async () => {
  const root = await createRootCa('Test');
  const ca = await createIssuingCa(root, 'Test');
  const dev = await generateKeyPair();
  const csr = await createCsr(dev, 'laptop-1');
  const issued = await issueDeviceCert(ca, csr, { tenant_id: 't1', device_id: 'd1' });
  const c = new X509Certificate(issued.pem);
  assert.match(c.subject, /CN=d1/);
  assert.ok(Math.abs(new Date(c.validTo).getTime() - (Date.now() + 30 * 86400_000)) < 60_000);
  assert.equal(certFingerprint(issued.pem), issued.fingerprint);
  // round trip of the stored key
  const keyPem = await exportPrivatePem(dev.privateKey);
  await importKeyPair(keyPem);

  const srv = await issueServerCert(ca, ['localhost', '127.0.0.1']);
  const chain = `${ca.pem}${root.pem}`;
  const server = createServer({ cert: srv.cert + ca.pem, key: srv.key, ca: chain, requestCert: true, rejectUnauthorized: false, minVersion: 'TLSv1.3' }, (req, res) => {
    const peer = (req.socket as TLSSocket).getPeerCertificate();
    res.end(JSON.stringify({ authorized: (req.socket as TLSSocket).authorized, fp: peer?.raw ? certFingerprint(peer.raw) : null }));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as { port: number }).port;
  try {
    const body = await new Promise<string>((resolve, reject) => {
      request({ host: '127.0.0.1', port, path: '/', ca: root.pem, cert: issued.pem + ca.pem, key: keyPem, servername: 'localhost' }, (res) => {
        let s = ''; res.on('data', (d) => (s += d)); res.on('end', () => resolve(s));
      }).on('error', reject).end();
    });
    assert.deepEqual(JSON.parse(body), { authorized: true, fp: issued.fingerprint });
    await assert.rejects(new Promise((resolve, reject) => {
      request({ host: '127.0.0.1', port, path: '/', ca: root.pem, maxVersion: 'TLSv1.2', servername: 'localhost' }, resolve).on('error', reject).end();
    }));
  } finally { server.close(); }
});

test('pki: a CSR with a broken signature is refused', async () => {
  const root = await createRootCa('Test');
  const csr = await createCsr(await generateKeyPair(), 'x');
  const b64 = csr.replace(/-----[^-]+-----|\s+/g, '');
  const der = Buffer.from(b64, 'base64');
  der[der.length - 5]! ^= 0xff;
  const bad = `-----BEGIN CERTIFICATE REQUEST-----\n${der.toString('base64')}\n-----END CERTIFICATE REQUEST-----\n`;
  await assert.rejects(issueDeviceCert(root, bad, { tenant_id: 't', device_id: 'd' }));
});

test('envelope: sign, verify, tamper, wrong type, unknown key', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const keys = new Map([['k1', ed25519FromRaw(ed25519Raw(publicKey))]]);
  const env = signEnvelope('command', { a: 1, b: [2] }, 'k1', privateKey);
  const ok = openEnvelope(env, 'command', keys);
  assert.ok(ok.ok && (ok.payload as { a: number }).a === 1);
  assert.deepEqual(openEnvelope(env, 'policy_bundle', keys), { ok: false, error: 'signature_invalid' });
  assert.deepEqual(openEnvelope({ ...env, signature: { ...env.signature, key_id: 'k2' } }, 'command', keys), { ok: false, error: 'signature_invalid' });
  const tampered = { ...env, payload: Buffer.from('{"a":2,"b":[2]}').toString('base64') };
  assert.deepEqual(openEnvelope(tampered, 'command', keys), { ok: false, error: 'signature_invalid' });
  assert.deepEqual(openEnvelope({ ...env, sha256: '0'.repeat(64) }, 'command', keys), { ok: false, error: 'sha256_mismatch' });
});
