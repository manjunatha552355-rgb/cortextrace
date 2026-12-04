import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { scenario } from '../framework.ts';
import { withEngine, admin, FAKE } from '../kit.ts';
import { entryHash, canonical } from '../../../src/storage/audit.ts';
import { trustedKeys, keyFingerprint } from '../../../src/core/remote-anchor.ts';
import type { Engine } from '../../../src/core/engine.ts';

/** The database refuses edits (append-only triggers); a same-user attacker drops the triggers first. */
function unlock(e: Engine) {
  assert.throws(() => e.store.db.exec(`UPDATE audit_log SET reason = 'x' WHERE seq = 1`), /append-only/);
  e.store.db.exec('DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete; DROP TRIGGER audit_anchors_no_update; DROP TRIGGER audit_anchors_no_delete;');
}
const fill = (e: Engine, n = 6) => {
  for (let i = 0; i < n; i++) e.audit.append({ actor: admin().actor, action: 'redteam.test', category: 'policy', target: `t${i}` });
  unlock(e);
};

/** Rewrites every row from `from` with a consistent new chain (what an attacker with DB access does). */
function rehash(e: Engine, from: number, edit: (r: any) => void) {
  const rows = e.store.db.prepare('SELECT * FROM audit_log WHERE seq >= ? ORDER BY seq').all(from) as any[];
  let prev = (e.store.db.prepare('SELECT hash FROM audit_log WHERE seq = ?').get(from - 1) as any)?.hash ?? '0'.repeat(64);
  for (const r of rows) {
    const ent = { ...r, actor: JSON.parse(r.actor), before: JSON.parse(r.before), after: JSON.parse(r.after), links: JSON.parse(r.links), prev_hash: prev };
    edit(ent);
    const h = entryHash(ent);
    e.store.db.prepare('UPDATE audit_log SET reason = ?, target = ?, prev_hash = ?, hash = ? WHERE seq = ?').run(ent.reason, ent.target, prev, h, r.seq);
    prev = h;
  }
}

scenario({
  id: 'RT-AUD-01', title: 'Edit one audit row to hide a weakening change', attack: ['T1070', 'T1565.001'], target: 'item 28 (hash chain)',
  preconditions: 'audit entries exist', steps: ['UPDATE audit_log SET reason = ... WHERE seq = 3'], expected: 'verify fails CRITICAL hash_mismatch at seq 3',
  run: () => withEngine((e) => {
    fill(e);
    e.store.db.prepare(`UPDATE audit_log SET reason = 'nothing to see' WHERE seq = 3`).run();
    const r = e.audit.verify();
    assert.equal(r.ok, false);
    assert.equal(r.first_bad_seq, 3);
    assert.ok(r.problems.some((p) => p.code === 'hash_mismatch'));
  }),
});

scenario({
  id: 'RT-AUD-02', title: 'Delete entries from the middle of the chain', attack: ['T1070'], target: 'item 28', preconditions: 'audit entries exist',
  steps: ['DELETE seq 2..3'], expected: 'verify fails CRITICAL gap', run: () => withEngine((e) => {
    fill(e);
    e.store.db.prepare('DELETE FROM audit_log WHERE seq IN (2, 3)').run();
    assert.ok(e.audit.verify().problems.some((p) => p.code === 'gap'));
  }),
});

scenario({
  id: 'RT-AUD-03', title: 'Rewrite the chain consistently (re-hash everything after the edit)', attack: ['T1070', 'T1565.001'], target: 'item 28/80 (anchors)',
  preconditions: 'entries anchored locally (table + file outside the DB)', steps: ['edit seq 2 and re-hash 2..N'],
  expected: 'verify fails CRITICAL anchor_mismatch', run: () => withEngine((e) => {
    fill(e);
    e.audit.anchor();
    rehash(e, 2, (x) => { if (x.seq === 2) x.reason = 'rewritten'; });
    const r = e.audit.verify();
    assert.equal(r.ok, false);
    assert.ok(r.problems.some((p) => p.code === 'anchor_mismatch'));
  }),
});

scenario({
  id: 'RT-AUD-04', title: 'Rewrite the chain and every local anchor; only the remote anchor remains', attack: ['T1070', 'T1565.001'],
  target: 'item 80 (remote anchors)', preconditions: 'remote anchor (signature-verified) for the old head',
  steps: ['re-hash the chain', 'rewrite audit_anchors and the anchor file to match'], expected: 'verify(remote) fails CRITICAL remote_anchor_mismatch',
  run: () => withEngine((e) => {
    fill(e);
    const remote = [{ seq: e.audit.head().seq, head_hash: e.audit.head().hash }];
    rehash(e, 1, (x) => { if (x.seq === 1) x.target = 'rewritten'; });
    e.store.db.prepare('DELETE FROM audit_anchors').run();
    writeFileSync(e.audit.anchorFile, '');
    e.audit.anchor();
    assert.equal(e.audit.verify().ok, true, 'locally consistent: the local anchors were rewritten too');
    const r = e.audit.verify(remote);
    assert.equal(r.ok, false);
    assert.ok(r.problems.some((p) => p.code === 'remote_anchor_mismatch'));
  }),
});

scenario({
  id: 'RT-AUD-05', title: 'Truncate the newest entries (restore an older database)', attack: ['T1070', 'T1490'], target: 'item 28',
  preconditions: 'entries anchored', steps: ['DELETE the last 3 entries'], expected: 'verify fails CRITICAL truncated',
  run: () => withEngine((e) => {
    fill(e);
    e.audit.anchor();
    const head = e.audit.head().seq;
    e.store.db.prepare('DELETE FROM audit_log WHERE seq > ?').run(head - 3);
    assert.ok(e.audit.verify().problems.some((p) => p.code === 'truncated'));
  }),
});

scenario({
  id: 'RT-AUD-06', title: 'Forge remote anchors with an attacker key the receiver presents as "current"', attack: ['T1553', 'T1565.001'],
  target: 'item 80 (pinned receiver key, no fetch-and-trust)', preconditions: 'pinned key fingerprint',
  steps: ['receiver lists a new current key with no rotation', 'with a rotation signed by the attacker key itself'],
  expected: 'attacker key is not trusted; problems reported', run: () => {
    const pin = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const evil = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pem = (k: any) => k.export({ type: 'spki', format: 'pem' }) as string;
    const pinned = keyFingerprint(pem(pin.publicKey));
    const evilFp = keyFingerprint(pem(evil.publicKey));
    let r = trustedKeys(pinned, { current: { key_sha256: evilFp, public_key_pem: pem(evil.publicKey) }, rotations: [] });
    assert.ok(!r.trusted.has(evilFp));
    const rotation = { old_key_sha256: evilFp, new_key_sha256: evilFp, old_public_key_pem: pem(evil.publicKey), new_public_key_pem: pem(evil.publicKey), issued_at: 1 };
    const signature = sign('sha256', Buffer.from(canonical(rotation)), { key: evil.privateKey, dsaEncoding: 'der' }).toString('base64');
    r = trustedKeys(pinned, { current: { key_sha256: evilFp, public_key_pem: pem(evil.publicKey) }, rotations: [{ rotation, signature } as any] });
    assert.ok(!r.trusted.has(evilFp));
    assert.ok(r.problems.length > 0);
  },
});

scenario({
  id: 'RT-AUD-07', title: 'Plant a secret in an audited reason or value', attack: ['T1552.001'], target: 'standing rule: no secrets in audit',
  preconditions: 'audited action', steps: ['reason and after-value carry a GitHub token, AWS key and private key'],
  expected: 'stored audit row holds only [REDACTED:...] markers', run: () => withEngine((e) => {
    e.audit.append({ actor: admin().actor, action: 'redteam.secret', category: 'policy', target: 'x', reason: `token ${FAKE.github}`, after: { note: `${FAKE.aws} ${FAKE.key}`, password: FAKE.password } });
    const row = JSON.stringify(e.store.db.prepare(`SELECT * FROM audit_log WHERE action = 'redteam.secret'`).get());
    for (const s of [FAKE.github, FAKE.aws, 'b3BlbnNzaC1rZXktdjEAAAAAredteamfake', FAKE.password]) assert.ok(!row.includes(s), 'secret stored in audit');
  }),
});
