import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verify, createPublicKey, randomBytes } from 'node:crypto';
import { handle, canonical, sha256, keyFingerprint, makeRotation, type SignedAnchor } from '../src/core.ts';
import { MemoryStore, LocalSigner } from '../src/memory.ts';

const TOKEN = randomBytes(32).toString('hex');
const H = (c: string) => c.repeat(64);

function setup() {
  const store = new MemoryStore();
  store.devices.set('dev-1', sha256(TOKEN));
  store.devices.set('dev-2', sha256('other-device-token-0000000000000000'));
  const signer = new LocalSigner();
  const call = (method: string, path: string, body?: unknown, token = TOKEN) => {
    const [p, qs = ''] = path.split('?');
    return handle({ method, path: p!, query: new URLSearchParams(qs), headers: { authorization: `Bearer ${token}` }, body: body === undefined ? null : JSON.stringify(body) }, { store, signer });
  };
  const post = (seq: number, hash = H('a'), device = 'dev-1', token = TOKEN) => call('POST', '/v1/anchors', { device_id: device, seq, head_hash: hash, ts: 1_700_000_000_000 + seq }, token);
  return { store, signer, call, post };
}

test('stores a signed anchor whose signature verifies with the published key; anchors carry the key fingerprint', async () => {
  const { post, call, signer } = setup();
  const r = await post(5);
  assert.equal(r.status, 201);
  const a = r.body as SignedAnchor & { stored: boolean };
  const keys = (await call('GET', '/v1/keys')).body as any;
  const pem = keys.current.public_key_pem;
  assert.equal(keys.current.key_sha256, keyFingerprint(await signer.publicKeyPem()));
  assert.equal(a.key_sha256, keys.current.key_sha256);
  assert.deepEqual(keys.rotations, []);
  assert.ok(verify('sha256', Buffer.from(canonical(a.anchor)), { key: createPublicKey(pem), dsaEncoding: 'der' }, Buffer.from(a.signature, 'base64')));
  const tampered = { ...a.anchor, head_hash: H('b') };
  assert.ok(!verify('sha256', Buffer.from(canonical(tampered)), { key: createPublicKey(pem), dsaEncoding: 'der' }, Buffer.from(a.signature, 'base64')));
});

test('replayed old anchor is rejected (rollback protection)', async () => {
  const { post } = setup();
  assert.equal((await post(10, H('a'))).status, 201);
  assert.equal((await post(20, H('b'))).status, 201);
  const replay = await post(10, H('a'));
  assert.equal(replay.status, 409);
  assert.equal((replay.body as any).error.code, 'stale_seq');
  assert.equal((await post(15, H('c'))).status, 409, 'any lower seq is refused, not only exact replays');
});

test('same seq: identical hash is an idempotent retry, a different hash is a conflict', async () => {
  const { post } = setup();
  assert.equal((await post(3, H('a'))).status, 201);
  const again = await post(3, H('a'));
  assert.equal(again.status, 200);
  assert.equal((again.body as any).duplicate, true);
  assert.equal((await post(3, H('f'))).status, 409);
});

test('a retry after a crash between the anchor write and the head update completes', async () => {
  const { store, post } = setup();
  const orig = store.putHead.bind(store);
  let failOnce = true;
  store.putHead = async (...a) => { if (failOnce) { failOnce = false; throw new Error('simulated crash'); } return orig(...a); };
  assert.equal((await post(7)).status, 500);
  assert.equal((await post(7)).status, 201, 'anchor already stored, head moves on retry');
  assert.equal((await store.getHead('dev-1'))!.head.seq, 7);
});

test('authentication: wrong token, another device token and unknown devices are refused', async () => {
  const { post, call } = setup();
  assert.equal((await post(1, H('a'), 'dev-1', 'wrong')).status, 401);
  assert.equal((await post(1, H('a'), 'dev-2', TOKEN)).status, 401, 'a token only works for its own device');
  assert.equal((await post(1, H('a'), 'nope', TOKEN)).status, 401);
  assert.equal((await call('GET', '/v1/anchors/dev-2', undefined, TOKEN)).status, 401);
});

test('validation: exact body shape, hex hash, positive seq, size limit', async () => {
  const { call } = setup();
  const bad = [
    { device_id: 'dev-1', seq: 0, head_hash: H('a'), ts: 1 },
    { device_id: 'dev-1', seq: 1.5, head_hash: H('a'), ts: 1 },
    { device_id: 'dev-1', seq: 1, head_hash: 'XYZ', ts: 1 },
    { device_id: 'dev-1', seq: 1, head_hash: H('a'), ts: 1, extra: true },
    { device_id: '../etc', seq: 1, head_hash: H('a'), ts: 1 },
  ];
  for (const b of bad) assert.equal((await call('POST', '/v1/anchors', b)).status, 422, JSON.stringify(b));
  assert.equal((await call('POST', '/v1/anchors', { pad: 'x'.repeat(5000) })).status, 413);
});

test('list returns signed anchors in seq order with cursor pagination', async () => {
  const { post, call } = setup();
  for (let s = 1; s <= 7; s++) assert.equal((await post(s, H(String(s)))).status, 201);
  const p1 = (await call('GET', '/v1/anchors/dev-1?after_seq=0&limit=3')).body as any;
  assert.deepEqual(p1.items.map((a: SignedAnchor) => a.anchor.seq), [1, 2, 3]);
  assert.equal(p1.next_after_seq, 3);
  const p3 = (await call('GET', '/v1/anchors/dev-1?after_seq=6&limit=3')).body as any;
  assert.deepEqual(p3.items.map((a: SignedAnchor) => a.anchor.seq), [7]);
  assert.equal(p3.next_after_seq, null);
});

test('rotation records are stored write-once and served with the keys; they are signed by the old key', async () => {
  const { store, signer, call } = setup();
  const next = new LocalSigner('next');
  const rec = await makeRotation(signer, await next.publicKeyPem(), 1000);
  assert.equal(await store.putRotation(rec), true);
  assert.equal(await store.putRotation(rec), false, 'write-once');
  const keys = (await call('GET', '/v1/keys')).body as any;
  assert.equal(keys.rotations.length, 1);
  const r = keys.rotations[0];
  assert.equal(r.rotation.old_key_sha256, keyFingerprint(await signer.publicKeyPem()));
  assert.ok(verify('sha256', Buffer.from(canonical(r.rotation)), { key: createPublicKey(await signer.publicKeyPem()), dsaEncoding: 'der' }, Buffer.from(r.signature, 'base64')));
});
