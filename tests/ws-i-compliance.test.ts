// WS-I item 29: compliance mappings, status, signed evidence packs. Informational, not legal advice.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { withEngine } from './helpers.ts';
import type { Engine } from '../src/core/engine.ts';
import { BUILTIN_MAPPING_TEXT, builtinMappings, validateMappingText, EVIDENCE_IDS } from '../src/compliance/frameworks.ts';
import { verifyPackFiles, readPackSource, toCsv } from '../src/compliance/service.ts';
import { CHECKS } from '../src/compliance/evidence.ts';
import { ChangeRefused } from '../src/core/config.ts';

const DAY = 86400_000;
const admin = (reason?: string) => ({ actor: { type: 'user' as const, id: 'owner@example.com', role: 'admin', via: 'test' }, reason: reason ?? null });
const analyst = { actor: { type: 'user' as const, id: 'ana', role: 'analyst', via: 'test' }, reason: null };
const SECRET = 'sk-ant-api03-THISISASECRETVALUE1234567890abcdef';

/** A device where every mapped control has its evidence: the "met" fixture. */
function metFixture(e: Engine, from: number, to: number) {
  const db = e.store.db;
  for (let t = from, i = 0; t <= to; t += DAY / 2, i++) {
    db.prepare("INSERT INTO events (event_id,event_version,ts,agent_id,agent_type,session_id,event_type,source,fidelity,severity,risk_score,labels,summary,payload,user_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
      .run(`ev-${i}`, 2, t, 'a1', 'claude-code', 's1', 'command_execution', 'hook', 'exact', 0, 1, '[]', 'ls', '{}', 'owner@example.com');
    db.prepare('INSERT INTO sessions (session_id,agent_id,agent_type,user,started_at,last_activity,event_count,risk_score) VALUES (?,?,?,?,?,?,?,?)').run(`s-${i}`, 'a1', 'claude-code', 'owner@example.com', t, t, 1, 5);
  }
  db.prepare("INSERT INTO agents (agent_id,agent_type,display_name,runtime,first_seen,last_seen,trust) VALUES ('a1','claude-code','Claude Code','node',?,?,'trusted')").run(from, to);
  db.prepare("INSERT INTO alerts (alert_id,dedup_key,incident_id,first_ts,last_ts,count,rule_id,title,severity,agent_id,agent_type,detection_id,status,acked_at) VALUES ('al1','k','i1',?,?,1,'policy.x','x',3,'a1','claude-code','d1','acknowledged',?)").run(from + 1000, from + 2000, from + 5000);
  db.prepare("INSERT INTO detections (detection_id,ts,rule_id,rule_name,agent_id,agent_type,event_id,classification,dimension,severity,confidence,reason,evidence,recommended_action,related) VALUES ('d1',?,'policy.x','x','a1','claude-code','ev-0','suspicious_indicator','policy',3,1,'r','[]','a','[]')").run(from + 1000);
  db.prepare("INSERT INTO approvals (approval_id,decision_id,created_at,expires_at,status,kind,request,severity,risk_score,reasons,agent_type,requester,approver,channel,verdict,decided_at) VALUES ('ap1','d1',?,?,'approved','command','{}','HIGH',50,'[]','claude-code','owner@example.com','owner@example.com','desktop','allow',?)").run(from + 10, to, from + 20);
  e.config.update({ gate: { mode: 'enforce' }, egress: { mode: 'enforce' }, policy: { require_signature: true }, retention: { days: 365 } }, admin('test fixture'));
  e.savePolicies(`apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: { id: p1, name: P1 }\nspec: { mode: enforce, decision: deny, match: { action: [command] }, conditions: [{ field: target, op: contains, value: nope }] }\n`, 'fixture', { actor: { type: 'system', id: 'fleet', role: null, via: 'fleet' }, reason: null }, 'sig'); // as a signed fleet bundle does: local changes are refused while signatures are required
  db.prepare('CREATE TABLE IF NOT EXISTS consent_records (id TEXT, user_id TEXT, created_at INTEGER)').run();
  db.prepare("INSERT INTO consent_records VALUES ('c1','owner@example.com',?)").run(from + 5);
  db.prepare('CREATE TABLE IF NOT EXISTS fleet_role_bindings (id TEXT)').run();
  db.prepare("INSERT INTO fleet_role_bindings VALUES ('r1')").run();
  e.audit.anchor();
}

test('built-in mappings validate, state the source version and that they are not legal advice; bad mappings are refused', () => {
  const ms = builtinMappings();
  assert.deepEqual(ms.map((m) => m.framework).sort(), ['dpdp', 'eu_ai_act', 'iso27001', 'nist_ai_rmf', 'soc2']);
  for (const m of ms) { assert.equal(m.not_legal_advice, true); assert.ok(m.source_version.length > 3); }
  // spot checks from the spec
  const iso = ms.find((m) => m.framework === 'iso27001')!;
  assert.ok(iso.controls.find((c) => c.id === 'A.8.16')?.checks.some((c) => c.evidence === 'detection.rules'));
  assert.ok(ms.find((m) => m.framework === 'soc2')!.controls.find((c) => c.id === 'CC7.2')!.checks.some((c) => c.evidence === 'incidents.records'));
  assert.ok(ms.find((m) => m.framework === 'eu_ai_act')!.controls.some((c) => c.id === 'Art.12') && ms.find((m) => m.framework === 'eu_ai_act')!.controls.some((c) => c.id === 'Art.14'));
  assert.deepEqual(ms.find((m) => m.framework === 'nist_ai_rmf')!.controls.map((c) => c.id), ['GOVERN', 'MAP', 'MEASURE', 'MANAGE']);
  assert.ok(ms.find((m) => m.framework === 'dpdp')!.controls.some((c) => c.checks.some((k) => k.evidence === 'consent.records')));
  // every evidence id has an implementation
  assert.deepEqual(Object.keys(CHECKS).sort(), [...EVIDENCE_IDS].sort());
  const base = BUILTIN_MAPPING_TEXT[0]!;
  assert.match(validateMappingText(base.replace('not_legal_advice: true', 'not_legal_advice: false')).errors.join(), /not_legal_advice/);
  assert.match(validateMappingText(base.replace('detection.rules', 'os.exec')).errors.join(), /evidence/);
  assert.match(validateMappingText(base + '  - { id: "A.8.16", title: dup, checks: [{ evidence: audit.integrity }] }\n').errors.join(), /duplicate control/);
  assert.ok(validateMappingText('a: &a [1]\nb: *a').errors.length);
});

test('every mapped control reaches met in the full fixture and a non-met state in the degraded fixture', async () => {
  const to = Date.now(), from = to - 10 * DAY;
  await withEngine(async (e) => {
    metFixture(e, from, to);
    for (const f of e.compliance.frameworks()) {
      const { status } = await e.compliance.evaluate(f.framework, from, to);
      for (const c of status.controls) assert.equal(c.status, 'met', `${f.framework} ${c.id}: ${c.checks.filter((k) => k.status !== 'met').map((k) => `${k.evidence}=${k.status} ${k.detail}`).join('; ')}`);
      assert.equal(status.summary.percent_met, 100);
    }
  });
  await withEngine(async (e) => {
    e.config.update({ monitoring: { paused: true }, features: { gate: false, egress: false }, privacy: { prompts: 'full' }, retention: { days: 1 } }, admin('degrade for test'));
    for (const f of e.compliance.frameworks()) {
      const { status } = await e.compliance.evaluate(f.framework, from, to);
      // retention is always configured and applied, so these two cannot degrade (documented in docs/COMPLIANCE.md)
      for (const c of status.controls.filter((x) => !['iso27001:A.8.10', 'dpdp:S.8(7)'].includes(`${f.framework}:${x.id}`))) assert.notEqual(c.status, 'met', `${f.framework} ${c.id} must not be met on an empty, switched-off device`);
      assert.ok(status.summary.gap >= 1);
      assert.match(status.disclaimer, /not legal advice/);
    }
  });
});

test('a feature that was off shows as a gap with the date range', async () => {
  const to = Date.now(), from = to - 10 * DAY;
  await withEngine(async (e) => {
    metFixture(e, from, to);
    e.config.update({ features: { egress: false } }, admin('turn off egress'));
    const st = await e.compliance.status('iso27001', from, to);
    const c = st.controls.find((x) => x.id === 'A.8.20')!;
    assert.equal(c.status, 'gap');
    assert.equal(c.checks[0]!.gap_from, from);
    assert.equal(c.checks[0]!.gap_to, to);
    // silent days inside the period: events only in the second half
    e.store.db.prepare('DELETE FROM events WHERE ts < ?').run(from + 5 * DAY);
    const cov = (await e.compliance.evaluate('iso27001', from, to)).status.controls.find((x) => x.id === 'A.8.16')!.checks.find((k) => k.evidence === 'monitoring.coverage')!;
    assert.equal(cov.status, 'partial');
    assert.ok(cov.gap_from! >= from && cov.gap_to! < from + 6 * DAY);
  });
});

test('continuous view: snapshots per day, trend and gap tasks', async () => {
  await withEngine(async (e) => {
    await e.compliance.snapshotAll();
    const f = e.compliance.frameworks().find((x) => x.framework === 'soc2')!;
    assert.ok(f.last_snapshot && f.last_snapshot.met + f.last_snapshot.partial + f.last_snapshot.gap === f.controls);
    assert.equal(e.compliance.trend('soc2', 7).length, 1);
    const tasks = e.compliance.tasks();
    assert.ok(tasks.length > 0 && tasks.every((t) => t.control_id && t.detail));
    e.config.update({ compliance: { frameworks: ['soc2'] } }, admin());
    assert.ok(e.compliance.tasks().every((t) => t.framework === 'soc2'));
  });
});

test('evidence pack: signed manifest verifies; modified, missing, extra files and a wrong key are detected', async () => {
  const to = Date.now(), from = to - 10 * DAY;
  await withEngine(async (e, dir) => {
    metFixture(e, from, to);
    const row = e.compliance.generate('iso27001', { from, to, mode: 'full' }, admin());
    assert.equal(row.status, 'generating');
    await e.compliance.idle();
    const p = e.compliance.pack(row.pack_id);
    assert.equal(p.status, 'ready');
    const paths = p.files.map((f) => f.path);
    for (const need of ['controls.json', 'controls.csv', 'README.md', 'audit/verification.json', 'audit/extract.jsonl', 'policies/index.json']) assert.ok(paths.includes(need), need);
    assert.ok(paths.some((x) => x.startsWith('records/')) && paths.some((x) => x.startsWith('policies/') && x.endsWith('.yaml')));
    const v = e.compliance.verify(row.pack_id);
    assert.equal(v.ok, true, v.problems.join());
    assert.equal(v.files_checked, p.files.length);
    // the same pack through the downloadable bundle
    const bundle = e.compliance.bundle(row.pack_id);
    const bpath = join(dir, 'bundle.json');
    writeFileSync(bpath, JSON.stringify(bundle));
    assert.equal(verifyPackFiles(readPackSource(bpath)).ok, true);
    // a trusted key that is not the signer
    const files = e.compliance.packFiles(row.pack_id);
    assert.equal(verifyPackFiles(files, { key_id: 'ed25519-' + '0'.repeat(32), public_key: Buffer.alloc(32).toString('base64') }).ok, false);
    assert.equal(verifyPackFiles(files, e.compliance.signingKey().public).ok, true);
    // tamper: change a control status, delete a file, add a file
    const t1 = new Map(files); t1.set('controls.csv', Buffer.from(t1.get('controls.csv')!.toString().replace('met', 'MET')));
    assert.match(verifyPackFiles(t1).problems.join(), /controls.csv was modified/);
    const t2 = new Map(files); t2.delete('audit/verification.json');
    assert.match(verifyPackFiles(t2).problems.join(), /missing file audit\/verification.json/);
    const t3 = new Map(files); t3.set('extra.txt', Buffer.from('x'));
    assert.match(verifyPackFiles(t3).problems.join(), /unlisted file extra.txt/);
    // tamper: swap the manifest for one signed by another key (self-consistent) is only caught by a trusted key
    const t4 = new Map(files); const m = JSON.parse(t4.get('manifest.json')!.toString()); m.envelope.signature.value = Buffer.alloc(64).toString('base64'); t4.set('manifest.json', Buffer.from(JSON.stringify(m)));
    assert.match(verifyPackFiles(t4).problems.join(), /bad signature/);
    assert.ok(e.audit.list({ action: 'compliance.pack_generated' }).entries.length === 1);
  });
});

test('evidence packs carry no secret values and pseudonymise user ids; real names need admin + reason', async () => {
  const to = Date.now(), from = to - 10 * DAY;
  await withEngine(async (e, dir) => {
    metFixture(e, from, to);
    // put secrets where an evidence record or policy snapshot could carry them
    e.store.db.prepare("UPDATE approvals SET requester = ?, channel = ?").run(`owner@example.com password=${SECRET}`, `token=${SECRET}`);
    e.store.db.prepare('UPDATE gate_policy_versions SET yaml = yaml || ?').run(`# api_key=${SECRET}\n`);
    e.store.db.prepare("UPDATE alerts SET rule_id = ?").run(`policy.${SECRET}`);
    e.audit.append({ actor: { type: 'user', id: 'owner@example.com', role: 'admin', via: 'test' }, action: 'x.y', category: 'system', target: `t ${SECRET}`, reason: `password=${SECRET}` });
    const row = e.compliance.generate('eu_ai_act', { from, to, mode: 'full' }, admin());
    await e.compliance.idle();
    const root = join(dir, 'compliance', 'packs', row.pack_id);
    const blob = [...e.compliance.packFiles(row.pack_id)].map(([, b]) => b.toString('utf8')).join('\n');
    assert.ok(!blob.includes(SECRET) && !blob.includes('THISISASECRET'), 'no secret value in any file');
    assert.ok(!blob.includes('owner@example.com'), 'user ids are pseudonymised by default');
    assert.match(blob, /u-[0-9a-f]{12}/);
    assert.ok(existsSync(join(root, 'manifest.json')));
    // real names: admin + reason
    assert.throws(() => e.compliance.generate('eu_ai_act', { from, to, mode: 'full', identify_users: true }, analyst), ChangeRefused);
    assert.throws(() => e.compliance.generate('eu_ai_act', { from, to, mode: 'full', identify_users: true }, admin()), /reason is required/);
    const named = e.compliance.generate('eu_ai_act', { from, to, mode: 'full', identify_users: true }, admin('auditor requested names for ticket 42'));
    await e.compliance.idle();
    assert.equal(e.compliance.pack(named.pack_id).pseudonymised, false);
    assert.ok([...e.compliance.packFiles(named.pack_id)].map(([, b]) => b.toString('utf8')).join('\n').includes('owner@example.com'));
    assert.ok(![...e.compliance.packFiles(named.pack_id)].map(([, b]) => b.toString('utf8')).join('\n').includes(SECRET));
    assert.equal(e.audit.list({ action: 'compliance.pack_requested', category: 'privilege' }).entries.length, 1);
  });
});

test('summary-only packs omit raw records and the audit extract; periods are validated; CSV is formula-safe', async () => {
  const to = Date.now(), from = to - 5 * DAY;
  await withEngine(async (e) => {
    metFixture(e, from, to);
    const row = e.compliance.generate('nist_ai_rmf', { from, to, mode: 'summary' }, admin());
    await e.compliance.idle();
    const paths = e.compliance.pack(row.pack_id).files.map((f) => f.path);
    assert.ok(!paths.some((x) => x.startsWith('records/')));
    assert.equal(readFileSync(join(e.dataDir, 'compliance', 'packs', row.pack_id, 'audit', 'extract.jsonl'), 'utf8'), '');
    assert.equal(e.compliance.verify(row.pack_id).ok, true);
    assert.throws(() => e.compliance.generate('nist_ai_rmf', { from: to, to: from, mode: 'summary' }, admin()), /period/);
    assert.throws(() => e.compliance.generate('nope', { from, to, mode: 'summary' }, admin()), /unknown framework/);
    assert.throws(() => e.compliance.pack('ep-missing'), /not found/);
  });
  assert.match(toCsv([{ a: '=HYPERLINK("http://x")', b: 'x,y' }]), /'=HYPERLINK/);
});

test('a pack interrupted by shutdown is marked failed, not left generating', async () => {
  const to = Date.now(), from = to - DAY;
  const { tempDir } = await import('./helpers.ts');
  const { Engine } = await import('../src/core/engine.ts');
  const { dir, cleanup } = tempDir();
  try {
    const e1 = new Engine({ dataDir: dir, collectors: false, home: dir });
    e1.store.db.prepare("INSERT INTO ws_i_evidence_packs (pack_id,framework,period_from,period_to,mode,pseudonymised,status,generated_at,generated_by,files_manifest) VALUES ('ep-x','soc2',?,?,'full',1,'generating',?,'t','[]')").run(from, to, Date.now());
    await e1.stop();
    const e2 = new Engine({ dataDir: dir, collectors: false, home: dir });
    assert.equal(e2.compliance.pack('ep-x').status, 'failed');
    await e2.stop();
  } finally { cleanup(); }
});

test('CLI: "compliance verify" passes a genuine pack and exits 2 on a modified one', async () => {
  const { execFileSync } = await import('node:child_process');
  const to = Date.now(), from = to - 3 * DAY;
  await withEngine(async (e, dir) => {
    const row = e.compliance.generate('dpdp', { from, to, mode: 'full' }, admin());
    await e.compliance.idle();
    const root = join(dir, 'compliance', 'packs', row.pack_id);
    const cli = join(import.meta.dirname, '..', 'src', 'cli.ts');
    const run = (...a: string[]) => { try { return { code: 0, out: execFileSync(process.execPath, [cli, ...a], { encoding: 'utf8', stdio: 'pipe' }) }; } catch (x) { const r = x as { status: number; stderr: string; stdout: string }; return { code: r.status, out: r.stderr + r.stdout }; } };
    const ok = run('compliance', 'verify', root, '--data-dir', dir);
    assert.equal(ok.code, 0, ok.out);
    assert.match(ok.out, /ok: \d+ files verified/);
    writeFileSync(join(root, 'controls.csv'), 'control_id,status\nS.5,met\n');
    const bad = run('compliance', 'verify', root, '--data-dir', dir);
    assert.equal(bad.code, 2);
    assert.match(bad.out, /controls.csv was modified/);
  });
});
