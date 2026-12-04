import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { copyFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Store } from '../src/storage/db.ts';
import { configSchema } from '../src/core/config.ts';
import { tempDir } from './helpers.ts';
import { IdentityService, judge, rawSignature, registerWorkload, signWorkload, verifyWorkload, type Exec } from '../src/supply/identity.ts';
import { LlmPolicy, llmShape } from '../src/supply/llm.ts';
import { IntelStore, parseStix, versionIn } from '../src/supply/intel.ts';

const mk = (dir: string) => new Store(join(dir, 'x.db'));
const cfg = (p: Record<string, unknown> = {}) => configSchema.parse(p);

// ---------- item 13 ----------
const win = (status: string, subject: string): Exec => async () => JSON.stringify({ status, subject, thumb: 'ABCDEF' });
test('item 13: official signed builds verify on each OS (mocked platform tools); renamed curl posing as claude is flagged', async () => {
  const w = await rawSignature('C:\\Apps\\claude.exe', 'win32', win('Valid', 'CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco'));
  assert.equal(judge('claude-code', 'C:\\Apps\\claude.exe', w).status, 'valid');
  const mac: Exec = async (_f, a) => (a[0] === '-dv' ? 'Authority=Developer ID Application: Anthropic PBC (Q6L2SF6YDW)\nAuthority=Developer ID Certification Authority\nTeamIdentifier=Q6L2SF6YDW\nCDHash=abc123' : '');
  const m = await rawSignature('/Applications/Claude.app/Contents/MacOS/claude', 'darwin', mac);
  assert.equal(judge('claude-desktop', '/Applications/Claude.app/Contents/MacOS/claude', m).status, 'valid');
  const lin: Exec = async (f, a) => (f === 'dpkg' && a[0] === '-S' ? 'code: /usr/share/code/code\n' : '');
  const l = await rawSignature('/usr/share/code/code', 'linux', lin);
  assert.equal(judge('vscode', '/usr/share/code/code', l).status, 'valid');
  // a renamed curl, unsigned or signed by someone else
  const curl = await rawSignature('C:\\Users\\x\\claude.exe', 'win32', win('NotSigned', ''));
  assert.equal(judge('claude-code', 'C:\\Users\\x\\claude.exe', curl).status, 'unsigned');
  const other = await rawSignature('C:\\Users\\x\\claude.exe', 'win32', win('Valid', 'CN="Totally Legit Software Ltd"'));
  assert.equal(judge('claude-code', 'C:\\Users\\x\\claude.exe', other).status, 'unexpected_publisher');
  // an agent name used by a different executable (curl copied to claude's path under another name)
  assert.equal(judge('claude-code', '/tmp/curl', { signed: true, valid: true, publisher: 'Anthropic', cert_sha256: null, team_id: null, detail: 'x' }).status, 'unexpected_publisher');
});

test('item 13: modified signed binary is flagged broken; interpreted agents verify by package source; exceptions expire', async () => {
  const broken = await rawSignature('C:\\a\\cursor.exe', 'win32', win('HashMismatch', 'CN="Anysphere Inc."'));
  assert.equal(judge('cursor', 'C:\\a\\cursor.exe', broken).status, 'broken');
  const macBroken: Exec = async (_f, a) => (a[0] === '-dv' ? 'Authority=Developer ID Application: Anysphere Inc (VDXQ22DGB9)\nTeamIdentifier=VDXQ22DGB9' : 'a sealed resource is missing or invalid');
  assert.equal(judge('cursor', '/Applications/Cursor.app/Contents/MacOS/Cursor', await rawSignature('/x', 'darwin', macBroken)).status, 'broken');
  const t = tempDir();
  try {
    const store = mk(t.dir);
    const svc = new IdentityService(store, { platform: 'linux', exec: async () => { throw new Error('no tools'); } });
    mkdirSync(join(t.dir, 'node_modules', '@anthropic-ai', 'claude-code'), { recursive: true });
    const script = join(t.dir, 'node_modules', '@anthropic-ai', 'claude-code', 'cli.js');
    writeFileSync(script, 'console.log(1)');
    const ok = await svc.verify('claude-code', process.execPath, { script });
    assert.equal(ok.signature_status, 'valid');
    assert.ok(ok.interpreted && ok.binary_sha256);
    const fake = join(t.dir, 'evil.js'); writeFileSync(fake, 'x');
    assert.equal((await svc.verify('claude-code', process.execPath, { script: fake })).signature_status, 'unexpected_publisher');
    assert.equal(svc.list('claude-code').length, 2);
    // broken only confirmed on the second sighting
    assert.equal(svc.confirmedBroken('cursor', '/x', 1000), false);
    assert.equal(svc.confirmedBroken('cursor', '/x', 40_000), true);
    const id = svc.requestException('cursor', null, 'internal build', 'dev', 7);
    assert.equal(svc.excepted('cursor'), false);
    svc.decideException(id, true, 'admin');
    assert.equal(svc.excepted('cursor'), true);
    assert.equal(svc.excepted('cursor', Date.now() + 8 * 86400_000), false);
    copyFileSync(script, join(t.dir, 'c.js'));
    store.close();
  } finally { t.cleanup(); }
});

test('item 13: custom agent workload identity signs and verifies; tampering fails', () => {
  const t = tempDir();
  try {
    const store = mk(t.dir);
    const { private_key } = registerWorkload(store, 'my-agent');
    const payload = { event: 'x', n: 1 };
    const sig = signWorkload(private_key, payload);
    assert.ok(verifyWorkload(store, 'my-agent', payload, sig));
    assert.ok(!verifyWorkload(store, 'my-agent', { event: 'x', n: 2 }, sig));
    assert.ok(!verifyWorkload(store, 'other', payload, sig));
    store.close();
  } finally { t.cleanup(); }
});

// ---------- item 42 ----------
test('item 42: blocked provider is refused; region and model allowlists; unknown OpenAI-shaped host is shadow AI; restricted data stays local', () => {
  const t = tempDir();
  try {
    const store = mk(t.dir);
    let llm = cfg({ llm: { allowed: [{ provider: 'anthropic' }, { provider: 'azure-openai', regions: ['centralindia'] }] } }).llm;
    const p = new LlmPolicy(store, () => llm);
    assert.equal(p.decide('api.anthropic.com', {}).allowed, true);
    const refused = p.decide('api.openai.com', {});
    assert.equal(refused.allowed, false);
    assert.match(refused.reason, /not on llm\.allowed/);
    assert.equal(p.decide('acme.openai.azure.com', {}).allowed, false); // region unknown: fail closed
    p.save({ provider: 'azure-openai', host_pattern: 'acme.openai.azure.com', region: 'centralindia', status: 'approved' }, 'admin');
    p.save({ provider: 'azure-openai', host_pattern: 'eu.openai.azure.com', region: 'westeurope', status: 'approved' }, 'admin');
    assert.equal(p.decide('acme.openai.azure.com', {}).allowed, true);
    assert.equal(p.decide('eu.openai.azure.com', {}).allowed, false);
    llm = cfg({ llm: { allowed: [{ provider: 'anthropic', models: ['claude-*'] }] } }).llm;
    assert.equal(p.decide('api.anthropic.com', { model: 'gpt-4o' }).allowed, false);
    assert.equal(p.decide('api.anthropic.com', { model: 'claude-sonnet-4' }).allowed, true);
    p.save({ provider: 'groq', host_pattern: 'api.groq.com', status: 'blocked' }, 'admin');
    llm = cfg({}).llm;
    assert.equal(p.decide('api.groq.com', {}).allowed, false);
    assert.equal(p.decide('example.com', {}).provider, null);
    // shadow AI
    assert.equal(llmShape('/v1/chat/completions'), 'path');
    assert.equal(llmShape('/x', { model: 'm', messages: [] }), 'body');
    assert.equal(llmShape('/index.html'), null);
    assert.equal(p.noteShadow('llm.internal.example.net', 'cursor', 'path'), true);
    assert.equal(p.noteShadow('api.openai.com', 'cursor', 'path'), false);
    assert.deepEqual(p.shadow().map((s) => s.host), ['llm.internal.example.net']);
    // restricted data local only
    llm = cfg({ llm: { restricted_data_local_only: true } }).llm;
    assert.equal(p.decide('api.anthropic.com', { classification: 'restricted' }).allowed, false);
    assert.equal(p.decide('localhost:11434', { classification: 'restricted' }).allowed, true);
    assert.equal(p.decide('api.anthropic.com', { classification: 'confidential' }).allowed, true);
    assert.ok(p.providers().find((x) => x.provider === 'ollama')!.local);
    store.close();
  } finally { t.cleanup(); }
});

// ---------- item 45 ----------
const BUNDLE = {
  type: 'bundle', id: 'bundle--1', objects: [
    { type: 'indicator', spec_version: '2.1', id: 'indicator--1', name: 'C2 domain', pattern: "[domain-name:value = 'evil-c2.example']", pattern_type: 'stix', valid_from: '2026-01-01T00:00:00Z', confidence: 90 },
    { type: 'indicator', spec_version: '2.1', id: 'indicator--2', pattern: "[ipv4-addr:value = '203.0.113.9']", pattern_type: 'stix', valid_from: '2026-01-01T00:00:00Z' },
    { type: 'indicator', spec_version: '2.1', id: 'indicator--3', pattern: "[file:hashes.'SHA-256' = '" + 'a'.repeat(64) + "']", pattern_type: 'stix', valid_from: '2026-01-01T00:00:00Z' },
    { type: 'malware', id: 'malware--1', name: 'ignored' },
  ],
};

test('item 45: STIX bundle imports; seeded indicator triggers a retro-hunt alert for a past event; suppress with reason', () => {
  const t = tempDir();
  try {
    const store = mk(t.dir);
    const intel = new IntelStore(store, () => cfg().intel);
    assert.equal(parseStix(BUNDLE).length, 3);
    const hits: string[] = [];
    intel.onMatch = (m) => hits.push(`${m.kind}:${m.indicator.value}`);
    // a past event 3 days ago
    store.db.prepare("INSERT INTO events (event_id,event_version,ts,agent_id,agent_type,session_id,event_type,source,fidelity,severity,risk_score,labels,payload) VALUES ('e1',2,?,'a','claude-code','s1','network_connection_metadata','network','observed',0,0,'[]',?)")
      .run(Date.now() - 3 * 86400_000, JSON.stringify({ host: 'sub.evil-c2.example', remote_port: 443 }));
    assert.equal(hits.length, 0);
    const r = intel.importStix('stix-sample', BUNDLE);
    assert.equal(r.added, 3);
    const hunt = intel.retrohunt(30);
    assert.equal(hunt.matches, 1);
    assert.deepEqual(hits, ['domain:evil-c2.example']);
    assert.equal(intel.retrohunt(30).matches, 0, 'a match is recorded once');
    assert.equal(intel.domain('evil-c2.example')!.confidence, 90);
    assert.equal(intel.ip('203.0.113.9')!.type, 'ip');
    const id = intel.domain('evil-c2.example')!.indicator_id;
    assert.throws(() => intel.suppress(id, ' '));
    intel.suppress(id, 'false positive: internal test domain');
    assert.equal(intel.domain('evil-c2.example'), null);
    store.close();
  } finally { t.cleanup(); }
});

test('item 45: min_confidence, expiry, package and agent-version indicators; signed feeds need a trusted key; feed outage goes stale', async () => {
  const t = tempDir();
  try {
    const store = mk(t.dir);
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pub = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const c = cfg({ intel: { min_confidence: 60, trusted_keys: [{ key_id: 'k1', public_key: pub }], feeds: [{ id: 'community', type: 'cortextrace', url: 'https://feed.example/intel.json' }] } });
    let fetchOk = true;
    const signed = { indicators: [{ type: 'package', value: 'npm:evil-lib', confidence: 95 }, { type: 'package', value: 'npm:meh-lib', confidence: 20 }, { type: 'agent_version', value: 'claude-code@>=1.0.0 <1.4.2', confidence: 80 }, { type: 'domain', value: 'old.example', confidence: 90, expires_at: 1 }] };
    const canon = (v: unknown) => JSON.stringify(v, (_k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x));
    const sig = sign(null, Buffer.from(canon(signed)), privateKey).toString('base64');
    const fetcher = async () => { if (!fetchOk) throw new Error('offline'); return new Response(JSON.stringify({ key_id: 'k1', signed, signature: sig })); };
    const intel = new IntelStore(store, () => c.intel, fetcher);
    const out = await intel.syncAll();
    assert.deepEqual(out.map((o) => o.error), [null]);
    assert.ok(intel.package({ ecosystem: 'npm', name: 'evil-lib', version: '1.0.0' }));
    assert.equal(intel.package({ ecosystem: 'npm', name: 'meh-lib', version: null }), null, 'below the confidence threshold');
    assert.equal(intel.domain('old.example'), null, 'expired');
    assert.ok(intel.agentVersion('claude-code', '1.2.0'));
    assert.equal(intel.agentVersion('claude-code', '1.5.0'), null);
    assert.equal(intel.status()[0]!.stale, false);
    // tampered feed is rejected
    const bad = new IntelStore(store, () => c.intel, async () => new Response(JSON.stringify({ key_id: 'k1', signed: { indicators: [{ type: 'domain', value: 'x.example' }] }, signature: sig })));
    assert.ok((await bad.syncAll())[0]!.error);
    // outage: last good data stays, feed goes stale after 24 h
    fetchOk = false;
    const later = Date.now() + 25 * 3600_000;
    assert.ok((await intel.syncAll(later))[0]!.error);
    assert.ok(intel.package({ ecosystem: 'npm', name: 'evil-lib', version: null }));
    assert.equal(intel.status(later)[0]!.stale, true);
    assert.equal(intel.staleFeeds(later).length, 1);
    assert.equal(versionIn('1.4.1', '>=1.0.0 <1.4.2'), true);
    assert.equal(versionIn('1.4.2', '>=1.0.0 <1.4.2'), false);
    store.close();
  } finally { t.cleanup(); }
});

test('item 45: feed URLs must be https (config), package matching at ingest', () => {
  assert.throws(() => configSchema.parse({ intel: { feeds: [{ id: 'x', type: 'stix', url: 'http://insecure.example/b.json' }] } }));
  const t = tempDir();
  try {
    const store = mk(t.dir);
    const intel = new IntelStore(store, () => cfg().intel);
    intel.upsert('seed', [{ type: 'package', value: 'npm:evil-lib', confidence: 90 }]);
    const hits: string[] = [];
    intel.onMatch = (m) => hits.push(m.detail);
    intel.matchIngested({ event_id: 'e9', timestamp: Date.now(), event_type: 'command_execution', payload: { command: 'npm install evil-lib@1.0.0' } });
    assert.equal(hits.length, 1);
    store.close();
  } finally { t.cleanup(); }
});
