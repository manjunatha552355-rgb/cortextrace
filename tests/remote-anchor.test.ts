// Endpoint <-> anchor receiver, end to end over HTTP: the receiver core with an in-memory store and local P-256 keys
// (same signature format as KMS ECDSA_SHA_256). AWS itself is covered by anchor-receiver/test/localstack.test.ts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';
import { writeFileSync, rmSync, mkdirSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { handle, sha256, makeRotation, keyFingerprint as rxFingerprint } from '../anchor-receiver/src/core.ts';
import { MemoryStore, LocalSigner } from '../anchor-receiver/src/memory.ts';
import { Store } from '../src/storage/db.ts';
import { AuditLog, entryHash } from '../src/storage/audit.ts';
import { shipAnchors, verifyAudit, lastSentSeq, readCredentials, keyFingerprint, type RemoteAnchorConfig } from '../src/core/remote-anchor.ts';
import { loadDeviceId } from '../src/core/engine.ts';
import { configSchema, ConfigStore } from '../src/core/config.ts';
import { GENESIS_HASH, type AuditEntry } from '../src/core/schema.ts';
import { tempDir, withEngine } from './helpers.ts';

const sys = { type: 'system' as const, id: 'test', role: null, via: 'engine' };

async function receiver(store = new MemoryStore(), signer = new LocalSigner()) {
  const server: Server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', async () => {
      const url = new URL(req.url!, 'http://x');
      const r = await handle({ method: req.method!, path: url.pathname, query: url.searchParams, headers: req.headers as any, body: body || null }, { store, signer });
      res.writeHead(r.status, { 'content-type': 'application/json' }).end(JSON.stringify(r.body));
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as any).port;
  return { store, signer, url: `http://127.0.0.1:${port}`, port, fingerprint: keyFingerprint(await signer.publicKeyPem()), close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }) };
}

/** One endpoint installation: its own data dir, random device id, provisioned token, pinned fingerprint. */
function endpoint(url: string, store: MemoryStore, pin: string | null) {
  const t = tempDir('ct-remote-');
  mkdirSync(t.dir, { recursive: true });
  const deviceId = loadDeviceId(t.dir);
  const token = randomBytes(32).toString('hex');
  store.devices.set(deviceId, sha256(token));
  const tokenFile = join(t.dir, 'anchor-token.json');
  writeFileSync(tokenFile, JSON.stringify({ device_id: deviceId, token }), { mode: 0o600 });
  if (process.platform !== 'win32') chmodSync(tokenFile, 0o600);
  const db = new Store(join(t.dir, 'ct.db'));
  const audit = new AuditLog(db, join(t.dir, 'audit-anchors.jsonl'));
  const cfg: RemoteAnchorConfig = { url, token_file: tokenFile, key_sha256: pin, device_id: deviceId };
  const add = (n: number) => { for (let i = 0; i < n; i++) audit.append({ actor: sys, action: 'config.changed', category: 'system', target: `k${i}` }); };
  return { t, db, audit, cfg, add, tokenFile, deviceId, close: () => { db.close(); t.cleanup(); } };
}

/** Same-user attacker: drop triggers, rewrite history consistently, wipe every local anchor. */
function rewriteEverything(db: Store, audit: AuditLog, anchorFile: string) {
  db.db.exec('DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete; DROP TRIGGER audit_anchors_no_delete;');
  db.db.exec(`UPDATE audit_log SET target = 'nothing happened' WHERE seq = 2`);
  let prev = GENESIS_HASH;
  for (let seq = 1; seq <= audit.head().seq; seq++) {
    const e = audit.get(seq)!;
    const body: Partial<AuditEntry> = { ...e, prev_hash: prev };
    delete body.hash;
    const h = entryHash(body as Omit<AuditEntry, 'hash'>);
    db.db.prepare('UPDATE audit_log SET prev_hash = ?, hash = ? WHERE seq = ?').run(prev, h, seq);
    prev = h;
  }
  db.db.exec('DELETE FROM audit_anchors');
  rmSync(anchorFile, { force: true });
}

test('fingerprint definition matches on both sides (DER SubjectPublicKeyInfo, SHA-256)', async () => {
  const pem = await new LocalSigner().publicKeyPem();
  assert.equal(keyFingerprint(pem), rxFingerprint(pem));
  assert.match(keyFingerprint(pem), /^[0-9a-f]{64}$/);
});

test('anchors are shipped, signed remotely and verified; a fully rewritten local chain is CRITICAL against them', async () => {
  const rx = await receiver();
  const ep = endpoint(rx.url, rx.store, rx.fingerprint);
  try {
    ep.add(5); ep.audit.anchor();
    ep.add(5); ep.audit.anchor();
    assert.deepEqual(await shipAnchors(ep.audit, ep.cfg), { sent: 2, status: 'ok' });
    assert.equal(lastSentSeq(ep.audit), 10);
    const ok = await verifyAudit(ep.audit, ep.cfg);
    assert.equal(ok.ok, true, JSON.stringify(ok.problems));
    assert.equal(ok.remote!.checked, 2);

    rewriteEverything(ep.db, ep.audit, ep.audit.anchorFile);
    assert.equal(ep.audit.verify().ok, true, 'locally the forged chain is self-consistent: only remote anchors can catch this');
    const r = await verifyAudit(ep.audit, ep.cfg);
    assert.equal(r.ok, false);
    assert.ok(r.problems.some((p) => p.code === 'remote_anchor_mismatch' && p.severity === 'CRITICAL'), JSON.stringify(r.problems));
  } finally { ep.close(); await rx.close(); }
});

test('truncating the local log below a remote anchor is CRITICAL', async () => {
  const rx = await receiver();
  const ep = endpoint(rx.url, rx.store, rx.fingerprint);
  try {
    ep.add(12); ep.audit.anchor();
    await shipAnchors(ep.audit, ep.cfg);
    ep.db.db.exec('DROP TRIGGER audit_log_no_delete; DROP TRIGGER audit_anchors_no_delete; DELETE FROM audit_log WHERE seq > 4; DELETE FROM audit_anchors;');
    rmSync(ep.audit.anchorFile, { force: true });
    const r = await verifyAudit(ep.audit, ep.cfg);
    assert.equal(r.ok, false);
    assert.ok(r.problems.some((p) => p.code === 'remote_truncated'), JSON.stringify(r.problems));
  } finally { ep.close(); await rx.close(); }
});

test('offline: anchors queue locally and are delivered in order once the receiver is back', async () => {
  const rx = await receiver();
  const port = rx.port;
  await rx.close();
  const ep = endpoint(`http://127.0.0.1:${port}`, rx.store, rx.fingerprint);
  try {
    ep.add(3); ep.audit.anchor();
    ep.add(3); ep.audit.anchor();
    const off = await shipAnchors(ep.audit, ep.cfg);
    assert.equal(off.status, 'offline');
    assert.equal(lastSentSeq(ep.audit), 0, 'nothing marked as sent');
    const back = await receiver(rx.store, rx.signer);
    try {
      ep.cfg.url = back.url;
      assert.deepEqual(await shipAnchors(ep.audit, ep.cfg), { sent: 2, status: 'ok' });
      assert.deepEqual((await rx.store.listAnchors(ep.deviceId, 0, 10)).map((a) => a.anchor.seq), [3, 6]);
    } finally { await back.close(); }
  } finally { ep.close(); }
});

test('a replayed older anchor (local log rolled back) is rejected by the receiver and reported', async () => {
  const rx = await receiver();
  const ep = endpoint(rx.url, rx.store, rx.fingerprint);
  try {
    ep.add(10); ep.audit.anchor();
    await shipAnchors(ep.audit, ep.cfg);
    // Restore an older database for the same device: fewer entries, nothing marked as sent.
    const oldDb = new Store(':memory:');
    const old = new AuditLog(oldDb, join(ep.t.dir, 'old-anchors.jsonl'));
    for (let i = 0; i < 4; i++) old.append({ actor: sys, action: 'config.changed', category: 'system', target: `k${i}` });
    old.anchor();
    const r = await shipAnchors(old, ep.cfg);
    assert.equal(r.status, 'rejected');
    assert.match(r.detail!, /409/);
    oldDb.close();
  } finally { ep.close(); await rx.close(); }
});

test('pinning is mandatory: no pin, or a pin that does not match the receiver, is CRITICAL; nothing is fetch-and-trusted', async () => {
  const rx = await receiver();
  const unpinned = endpoint(rx.url, rx.store, null);
  const wrong = endpoint(rx.url, rx.store, keyFingerprint(await new LocalSigner().publicKeyPem()));
  try {
    unpinned.add(2); unpinned.audit.anchor();
    assert.equal((await shipAnchors(unpinned.audit, unpinned.cfg)).status, 'misconfigured', 'no anchors sent without a pin');
    const r1 = await verifyAudit(unpinned.audit, unpinned.cfg);
    assert.ok(r1.problems.some((p) => p.code === 'remote_not_pinned' && p.severity === 'CRITICAL'));

    wrong.add(2); wrong.audit.anchor();
    await shipAnchors(wrong.audit, wrong.cfg);
    const r2 = await verifyAudit(wrong.audit, wrong.cfg);
    assert.equal(r2.ok, false);
    assert.ok(r2.problems.some((p) => p.code === 'remote_bad_signature' && /untrusted key|pinned key/.test(p.message)), JSON.stringify(r2.problems));
    assert.ok(r2.problems.some((p) => p.code === 'remote_gap'), 'the sent anchor is not among the verified ones');
  } finally { unpinned.close(); wrong.close(); await rx.close(); }
});

test('key rotation: anchors signed before and after a rotation signed by the old key both verify against the original pin', async () => {
  const oldKey = new LocalSigner('k1');
  const rx = await receiver(new MemoryStore(), oldKey);
  const ep = endpoint(rx.url, rx.store, rx.fingerprint);
  try {
    ep.add(3); ep.audit.anchor();
    await shipAnchors(ep.audit, ep.cfg);
    await rx.close();
    const newKey = new LocalSigner('k2');
    await rx.store.putRotation(await makeRotation(oldKey, await newKey.publicKeyPem(), 1));
    const rx2 = await receiver(rx.store, newKey);
    try {
      ep.cfg.url = rx2.url;
      ep.add(3); ep.audit.anchor();
      assert.equal((await shipAnchors(ep.audit, ep.cfg)).status, 'ok');
      const r = await verifyAudit(ep.audit, ep.cfg);
      assert.equal(r.ok, true, JSON.stringify(r.problems));
      assert.equal(r.remote!.checked, 2);
    } finally { await rx2.close(); }
  } finally { ep.close(); }
});

test('key rotation not signed by the old key is refused: the swapped receiver cannot vouch for anything', async () => {
  const oldKey = new LocalSigner('k1');
  const rx = await receiver(new MemoryStore(), oldKey);
  const ep = endpoint(rx.url, rx.store, rx.fingerprint);
  try {
    ep.add(2); ep.audit.anchor();
    await shipAnchors(ep.audit, ep.cfg);
    await rx.close();
    const attacker = new LocalSigner('evil');
    // A "rotation" claiming to come from the pinned key, but signed by the attacker's key.
    const forged = await makeRotation(attacker, await attacker.publicKeyPem(), 1);
    forged.rotation.old_key_sha256 = rx.fingerprint;
    forged.rotation.old_public_key_pem = await oldKey.publicKeyPem();
    await rx.store.putRotation(forged);
    const rx2 = await receiver(rx.store, attacker);
    try {
      ep.cfg.url = rx2.url;
      ep.add(2); ep.audit.anchor();
      await shipAnchors(ep.audit, ep.cfg);
      const r = await verifyAudit(ep.audit, ep.cfg);
      assert.equal(r.ok, false);
      assert.ok(r.problems.some((p) => /not signed by the key it rotates from/.test(p.message)), JSON.stringify(r.problems));
      assert.ok(r.problems.some((p) => /current key .* not reachable/.test(p.message)));
      assert.ok(r.problems.some((p) => /untrusted key/.test(p.message)), 'the anchor signed by the attacker key is not accepted');
    } finally { await rx2.close(); }
  } finally { ep.close(); }
});

test('device id: random UUID created once and kept; a token file issued for another device is refused', () => {
  const t = tempDir('ct-dev-');
  try {
    const a = loadDeviceId(t.dir);
    assert.match(a, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.equal(loadDeviceId(t.dir), a, 'stable across runs');
    const f = join(t.dir, 'tok.json');
    writeFileSync(f, JSON.stringify({ device_id: randomUUID(), token: 'x'.repeat(64) }), { mode: 0o600 });
    if (process.platform !== 'win32') chmodSync(f, 0o600);
    assert.throws(() => readCredentials(f, a), /issued for device/);
  } finally { t.cleanup(); }
});

test('config: a receiver URL without a token file and pinned fingerprint is refused; the pin cannot be dropped quietly', async () => {
  await withEngine((e) => {
    const user = { actor: { type: 'user' as const, id: 'u', role: 'admin', via: 'desktop' }, reason: 'setup' };
    assert.throws(() => e.config.update({ audit: { remote_anchor_url: 'https://rx.example' } }, user), /remote_anchor_key_sha256/);
    assert.throws(() => configSchema.parse({ audit: { remote_anchor_key_sha256: 'not-hex' } }));
    e.config.update({ audit: { remote_anchor_token_file: '/t.json', remote_anchor_key_sha256: 'a'.repeat(64) } }, user);
    e.config.update({ audit: { remote_anchor_url: 'https://rx.example' } }, user);
    assert.throws(() => e.config.update({ audit: { remote_anchor_key_sha256: 'b'.repeat(64) } }, { ...user, reason: null }), /reason_required/, 'changing the pin is a weakening change');
    assert.throws(() => e.config.update({ audit: { remote_anchor_key_sha256: null } }, user), /remote_anchor_key_sha256/);
  });
  assert.ok(ConfigStore);
});

test('token file must be readable by the user only (POSIX) and well-formed', { skip: process.platform === 'win32' ? 'POSIX permissions' : false }, () => {
  const t = tempDir('ct-tok-');
  try {
    mkdirSync(t.dir, { recursive: true });
    const f = join(t.dir, 'tok.json');
    writeFileSync(f, JSON.stringify({ device_id: 'd', token: 'x'.repeat(64) }), { mode: 0o644 });
    chmodSync(f, 0o644);
    assert.throws(() => readCredentials(f), /chmod 600/);
    chmodSync(f, 0o600);
    assert.equal(readCredentials(f).device_id, 'd');
  } finally { t.cleanup(); }
});
