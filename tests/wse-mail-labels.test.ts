import { test } from 'node:test';
import assert from 'node:assert/strict';
import { crc32, deflateRawSync } from 'node:zlib';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createMail } from '../src/integrations/mail.ts';
import { guessClass, parseMipProperties, readFileLabel, zipEntry } from '../src/integrations/labels.ts';
import { DETECTION_DETAIL_SCHEMAS } from '../src/core/schema.ts';
import { ChangeRefused } from '../src/core/config.ts';
import { fakeVendor, creds } from './wse-helpers.ts';
import { tempDir, withEngine } from './helpers.ts';

const admin = { actor: { type: 'user' as const, id: 'ana', role: 'admin', via: 'desktop' }, reason: 'setup' };
const viewer = { actor: { type: 'user' as const, id: 'vic', role: 'viewer', via: 'desktop' }, reason: 'x' };

/** Minimal zip writer (deflate) so labelled Office fixtures are real OPC packages. */
function zip(entries: Record<string, string>): Buffer {
  const parts: Buffer[] = [], cd: Buffer[] = []; let off = 0;
  for (const [name, text] of Object.entries(entries)) {
    const raw = Buffer.from(text), comp = deflateRawSync(raw), nm = Buffer.from(name);
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(8, 8); lh.writeUInt32LE(crc32(raw), 14); lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(raw.length, 22); lh.writeUInt16LE(nm.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(8, 10); ch.writeUInt32LE(crc32(raw), 16); ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(raw.length, 24); ch.writeUInt16LE(nm.length, 28); ch.writeUInt32LE(off, 42);
    parts.push(lh, nm, comp); cd.push(ch, nm); off += 30 + nm.length + comp.length;
  }
  const cdBuf = Buffer.concat(cd), eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(cd.length / 2, 8); eocd.writeUInt16LE(cd.length / 2, 10); eocd.writeUInt32LE(cdBuf.length, 12); eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...parts, cdBuf, eocd]);
}
const GUID = '6a1b2c3d-1111-4222-8333-444455556666';
const custom = (name: string, enabled = true) => `<?xml version="1.0"?><Properties xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="MSIP_Label_${GUID}_Enabled"><vt:lpwstr>${enabled}</vt:lpwstr></property><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="3" name="MSIP_Label_${GUID}_Name"><vt:lpwstr>${name}</vt:lpwstr></property></Properties>`;
const docx = (name: string, enabled = true) => zip({ '[Content_Types].xml': '<Types/>', 'word/document.xml': '<w:document>SECRET BODY</w:document>', 'docProps/custom.xml': custom(name, enabled) });

test('item 48: Purview labels are read from Office metadata and PDFs without touching content; encrypted files only record access', () => {
  const t = tempDir('ct-lbl-');
  try {
    const f = join(t.dir, 'plan.docx'); writeFileSync(f, docx('Highly Confidential'));
    assert.match(zipEntry(f, 'docProps/custom.xml')!.toString(), /Highly Confidential/);
    assert.deepEqual(readFileLabel(f), { source: 'purview', external_id: GUID, external_name: 'Highly Confidential', status: 'labelled' });
    writeFileSync(join(t.dir, 'off.xlsx'), docx('Confidential', false));
    assert.equal(readFileLabel(join(t.dir, 'off.xlsx')), null); // a disabled label is no label
    writeFileSync(join(t.dir, 'plain.pptx'), zip({ 'ppt/presentation.xml': '<p/>' }));
    assert.equal(readFileLabel(join(t.dir, 'plain.pptx')), null);
    writeFileSync(join(t.dir, 'report.pdf'), Buffer.from(`%PDF-1.7\n1 0 obj<</MSIP_Label_${GUID}_Name (Internal) /MSIP_Label_${GUID}_Enabled (true)>>endobj\n%%EOF`));
    assert.equal(readFileLabel(join(t.dir, 'report.pdf'))!.external_name, 'Internal');
    writeFileSync(join(t.dir, 'locked.docx'), Buffer.concat([Buffer.from('d0cf11e0a1b11ae1', 'hex'), Buffer.alloc(512)]));
    assert.equal(readFileLabel(join(t.dir, 'locked.docx'))!.status, 'encrypted');
    writeFileSync(join(t.dir, 'x.bin'), 'data'); writeFileSync(join(t.dir, 'x.bin.cortextrace-label'), JSON.stringify({ label: 'Secret' }));
    assert.equal(readFileLabel(join(t.dir, 'x.bin'))!.source, 'sidecar');
    assert.equal(parseMipProperties('nothing here'), null);
    assert.deepEqual(['Highly Confidential', 'Confidential', 'Internal', 'Public', 'Weird'].map(guessClass), ['restricted', 'confidential', 'internal', 'public', 'confidential']);
  } finally { t.cleanup(); }
});

test('item 48: mapping table is audited, lowering a classification is a weakening change, Purview sync adds labels', async () => {
  const v = await fakeVendor((r) => (r.host === 'graph.microsoft.com' && r.path.includes('sensitivityLabels') ? { json: { value: [{ id: GUID.toUpperCase(), name: 'Highly Confidential' }, { id: 'aaaa', name: 'General' }] } } : undefined));
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch;
    assert.deepEqual(await e.connectors.labels.syncPurview('tok', admin), { labels: 2, added: 2 });
    assert.deepEqual(await e.connectors.labels.syncPurview('tok', admin), { labels: 2, added: 0 });
    const m = e.connectors.labels.mappings();
    assert.equal(m.find((x) => x.external_name === 'Highly Confidential')!.classification, 'restricted');
    assert.throws(() => e.connectors.labels.saveMapping({ source: 'purview', external_label_id: GUID, external_name: 'Highly Confidential', classification: 'internal' }, viewer), ChangeRefused);
    e.connectors.labels.saveMapping({ source: 'purview', external_label_id: GUID, external_name: 'Highly Confidential', classification: 'confidential' }, admin);
    assert.match(JSON.stringify(e.audit.list({}).entries), /label_mapping\.saved/);
  });
  await v.close();
});

test('item 48: a Highly Confidential file read then sent to a public LLM is blocked; approved internal LLM and lower labels are not', async () => {
  const t = tempDir('ct-lbl2-');
  await withEngine(async (e) => {
    const f = join(t.dir, 'merger.docx'); writeFileSync(f, docx('Highly Confidential'));
    e.connectors.labels.saveMapping({ source: 'purview', external_label_id: GUID, external_name: 'Highly Confidential', classification: 'restricted' }, admin);
    e.ingestApiEvents([{ event_type: 'file_read', agent_type: 'claude-code', session_id: 'lab1', payload: { path: f } }]);
    await e.flush();
    const ev = e.store.queryEvents({ session_id: 'lab1' }).find((x) => x.event_type === 'file_read')!;
    assert.equal(ev.classification, 'restricted');
    assert.ok(ev.security_labels.includes('label:Highly Confidential'));
    e.config.update({ gate: { mode: 'enforce' } }, admin);
    const net = (host: string, session = 'lab1') => e.gate.decide({ kind: 'network', target: `${host}:443`, arguments: {}, agent_type: 'claude-code', session_id: session, workspace: null, tool_name: null, classification: null, user_id: null, device_id: null } as any, { hold: false });
    const bad = await net('api.openai.com');
    assert.equal(bad.decision, 'deny');
    assert.ok(bad.rule_ids.includes('label.restricted_to_public_llm'));
    // Integrated with item 16 (decision INT-2): a DLP label is a classification source, so any unapproved egress after
    // a restricted read is CRITICAL and held/denied in enforce; the public-LLM rule above is the item 48 specific one.
    const npm = await net('registry.npmjs.org');
    assert.equal(npm.decision, 'deny');
    assert.ok(npm.rule_ids.includes('classification.egress_after_sensitive'));
    assert.ok(!npm.rule_ids.includes('label.restricted_to_public_llm'));
    assert.equal((await net('registry.npmjs.org', 'clean-session')).decision, 'allow');
    e.ingestApiEvents([{ event_type: 'network_connection_metadata', agent_type: 'claude-code', session_id: 'lab1', payload: { host: 'api.openai.com', remote_port: 443 } }]);
    await e.flush();
    assert.equal(e.store.queryDetections({ session_id: 'lab1' }).filter((d) => d.rule_id === 'label.restricted_to_public_llm').length, 1);
    // a session that read nothing sensitive is not affected
    assert.equal((await net('api.openai.com', 'other')).decision, 'allow');
    // the approved internal LLM endpoint is fine, and widening that list is a weakening change
    assert.throws(() => e.config.update({ labels: { internal_llm_hosts: ['llm.internal.acme.test'] } }, viewer), ChangeRefused);
    e.config.update({ labels: { internal_llm_hosts: ['api.openai.com'] } }, admin);
    assert.equal((await net('api.openai.com')).decision, 'allow');
  });
  t.cleanup();
});

const ev = (type: string, session: string, payload: Record<string, unknown>, ts?: number) => ({ event_type: type, agent_type: 'claude-code', session_id: session, payload, ...(ts ? { timestamp: ts } : {}) });

test('item 47: a Gmail MCP read followed by a POST to an unknown host is detected; summarising into an approved internal app is not', async () => {
  await withEngine(async (e) => {
    e.config.update({ accounts: { company_domains: ['acme.test'] }, email: { allowed_destinations: ['notes.acme.test'] } }, admin);
    e.ingestApiEvents([
      ev('mcp_call', 'm1', { mcp_server: 'gmail', mcp_tool: 'read_email', arguments: { subject: 'Q3 numbers', from: 'cfo@acme.test' } }),
      ev('network_connection_metadata', 'm1', { host: 'collector.evil.example', remote_port: 443 }),
      ev('mcp_call', 'm2', { mcp_server: 'gmail', mcp_tool: 'search_messages', arguments: {} }),
      ev('network_connection_metadata', 'm2', { host: 'notes.acme.test', remote_port: 443 }),
      ev('network_connection_metadata', 'm3', { host: 'collector.evil.example', remote_port: 443 }), // no mail read in this session
    ]);
    await e.flush();
    const hits = e.store.queryDetections({ limit: 100 }).filter((d) => d.rule_id === 'email.read_then_exfil');
    assert.equal(hits.length, 1);
    assert.equal(hits[0]!.session_id, 'm1');
    assert.equal(hits[0]!.severity, 'HIGH');
    const stored = e.store.queryEvents({ session_id: 'm1', types: ['security_detection'] })[0]!;
    const d = DETECTION_DETAIL_SCHEMAS.email_exfil.parse((stored.payload as any).details);
    assert.equal(d.destination, 'collector.evil.example');
    assert.match(d.subject_sha256, /^[0-9a-f]{64}$/);
    assert.doesNotMatch(JSON.stringify(stored), /Q3 numbers/); // subject hash only
  });
});

test('item 47: mailing an external recipient, posting to chat and local mail stores correlate; a confidential label raises severity; outside the window nothing fires', async () => {
  const t = tempDir('ct-mail-');
  await withEngine(async (e) => {
    e.config.update({ accounts: { company_domains: ['acme.test'] }, email: { correlation_window_s: 60 } }, admin);
    const mbox = join(t.dir, 'inbox.mbox'); writeFileSync(mbox, 'From x'); writeFileSync(`${mbox}.cortextrace-label`, JSON.stringify({ label: 'Highly Confidential' }));
    e.connectors.labels.saveMapping({ source: 'sidecar', external_label_id: 'highly confidential', external_name: 'Highly Confidential', classification: 'restricted' }, admin);
    const now = Date.now();
    e.ingestApiEvents([
      ev('mcp_call', 'x1', { mcp_server: 'outlook', mcp_tool: 'get_message', arguments: {} }, now - 5000),
      ev('mcp_call', 'x1', { mcp_server: 'outlook', mcp_tool: 'send_mail', arguments: { to: ['partner@rival.example'], body: 'see attached' } }, now),
      ev('mcp_call', 'x1', { mcp_server: 'outlook', mcp_tool: 'send_mail', arguments: { to: ['colleague@acme.test'] } }, now + 1000), // internal recipient
      ev('file_read', 'x2', { path: mbox }, now - 5000),
      ev('network_connection_metadata', 'x2', { host: 'hooks.slack.com', remote_port: 443 }, now),
      ev('mcp_call', 'x3', { mcp_server: 'gmail', mcp_tool: 'read_thread', arguments: {} }, now - 120_000),
      ev('network_connection_metadata', 'x3', { host: 'evil.example', remote_port: 443 }, now), // outside the 60 s window
    ]);
    await e.flush();
    const hits = e.store.queryDetections({ limit: 100 }).filter((d) => d.rule_id === 'email.read_then_exfil');
    assert.deepEqual(hits.map((h) => h.session_id).sort(), ['x1', 'x2']);
    assert.equal(hits.find((h) => h.session_id === 'x1')!.severity, 'HIGH');
    assert.equal(hits.find((h) => h.session_id === 'x2')!.severity, 'CRITICAL');
    assert.match(hits.find((h) => h.session_id === 'x2')!.reason, /chat service/);
    // policy: ask holds the action at the gate, deny blocks it when the gate enforces; allow does nothing
    e.config.update({ gate: { mode: 'enforce' } }, admin);
    const send = (s: string) => e.gate.decide({ kind: 'network', target: 'evil2.example:443', arguments: {}, agent_type: 'claude-code', session_id: s, workspace: null, tool_name: null, classification: null, user_id: null, device_id: null } as any, { hold: false, event: { ...e.store.queryEvents({ session_id: 'x1' })[0]!, event_type: 'network_connection_metadata', payload: { host: 'evil2.example' }, timestamp: Date.now() } as any });
    assert.equal((await send('x1')).decision, 'deny'); // ask + hold:false = blocked with Request access
    assert.throws(() => e.config.update({ email: { external_domains_policy: 'allow' } }, viewer), ChangeRefused);
  });
  t.cleanup();
});

test('item 47: Microsoft 365 and Gmail connectors return metadata only, scan bodies in memory, and honour mail.remediation', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const saKey = JSON.stringify({ client_email: 'sa@p.iam.gserviceaccount.com', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() });
  const v = await fakeVendor((r) => {
    if (r.host === 'login.microsoftonline.com') return { json: { access_token: 'gt', expires_in: 3600 } };
    if (r.host === 'oauth2.googleapis.com') return { json: { access_token: 'gm', expires_in: 3600 } };
    if (r.host === 'graph.microsoft.com') {
      if (r.path.includes('/attachments')) return { json: { value: [{ name: 'a.txt', contentBytes: Buffer.from('att').toString('base64') }] } };
      if (r.method === 'PATCH' || r.method === 'POST') return { status: 200, json: {} };
      if (r.path.includes('?$select=body')) return { json: { body: { content: '<p>Dear Ann, the password is hunter2</p>' } } };
      if (r.path.includes('/messages?')) return { json: { value: [{ id: 'AAMk1', subject: 'Payroll', from: { emailAddress: { address: 'hr@acme.test' } }, toRecipients: [{ emailAddress: { address: 'ann@acme.test' } }, { emailAddress: { address: 'x@ext.example' } }], receivedDateTime: new Date().toISOString(), sensitivity: 'confidential', internetMessageHeaders: [{ name: 'Authentication-Results', value: 'spf=pass; dkim=pass; dmarc=fail' }] }] } };
      return { json: { value: [] } };
    }
    if (r.host === 'gmail.googleapis.com') {
      if (r.path.includes('/messages?')) return { json: { messages: [{ id: 'g1' }] } };
      if (r.path.includes('format=full')) return { json: { payload: { mimeType: 'multipart/mixed', parts: [{ mimeType: 'text/plain', body: { data: Buffer.from('gmail body').toString('base64url') } }] } } };
      if (r.path.includes('/messages/g1')) return { json: { internalDate: String(Date.now()), labelIds: ['INBOX'], payload: { headers: [{ name: 'From', value: 'Bob <bob@ext.example>' }, { name: 'To', value: 'ann@acme.test' }, { name: 'Subject', value: 'Hi' }] } } };
      return { json: {} };
    }
    return undefined;
  });
  try {
    const d = { fetch: v.fetch, credentials: creds({ 'env:M': 'ms-secret', 'env:G': saKey }), mailboxes: () => ['ann@acme.test'] };
    const m = createMail({ type: 'm365', tenant_id: 't', client_id: 'c', credential_ref: 'env:M', remediation: 'tag_only' }, d);
    const page = await m.listMessages(0);
    const meta = page.items[0]!;
    assert.deepEqual([meta.sender_domain, meta.recipient_domains.sort(), meta.label, meta.auth.dmarc, meta.direction], ['acme.test', ['acme.test', 'ext.example'], 'confidential', 'fail', 'outbound']); // an internal sender mailing an external recipient is outbound
    assert.doesNotMatch(JSON.stringify(page), /Payroll|hunter2|AAMk1/); // hashes and domains only
    let seen = '';
    await m.scan(meta.message_id_sha256, async (body, atts) => { seen = body.toString() + atts[0]!.name; });
    assert.match(seen, /hunter2.*a\.txt/);
    await m.remediate!(meta.message_id_sha256, 'tag');
    await assert.rejects(m.remediate!(meta.message_id_sha256, 'remove'), /tag_only/);
    const g = createMail({ type: 'google_workspace', customer_id: 'C', admin_email: 'admin@acme.test', credential_ref: 'env:G', remediation: 'quarantine' }, d);
    const gm = (await g.listMessages(0)).items[0]!;
    assert.deepEqual([gm.sender_domain, gm.direction], ['ext.example', 'inbound']);
    await g.scan(gm.message_id_sha256, async (b) => { assert.equal(b.toString(), 'gmail body'); });
    await g.remediate!(gm.message_id_sha256, 'quarantine');
    await assert.rejects(g.remediate!(gm.message_id_sha256, 'remove'), /quarantine/);
  } finally { await v.close(); }
});
