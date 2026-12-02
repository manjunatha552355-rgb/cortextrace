// Item 47: email-aware detection. (a) correlation: an agent session that read company mail (mail MCP tools, Graph or Gmail
// API calls, local mail stores) and then sends data to a non-approved destination, mails external recipients or posts to
// chat raises an `email_exfil` detection; (b) optional server-side connectors (Microsoft 365 Graph, Google Workspace Gmail)
// that return metadata only (hashes, domains) and fetch bodies only into memory for scanning. Mail bodies are never stored.
import { createHash } from 'node:crypto';
import { DETECTION_DETAIL_SCHEMAS, type AgentEvent, type Severity } from '../core/schema.ts';
import type { Config } from '../core/config.ts';
import { mailConfigSchema, type MailConnector, type MailConfig, type MailMessageMeta, type TestResult } from '../contracts/connectors.ts';
import type { Page } from '../contracts/storage.ts';
import type { DetectorExtension } from '../detection/detector.ts';
import type { GateHit } from './accounts.ts';
import { ConnectorError, entraToken, googleToken, json, probe, request, type CredentialResolver, type Fetch } from './net.ts';

const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const MAIL_SERVER = /gmail|outlook|office365|m365|exchange|imap|pop3|mail|proton|fastmail/i;
const READ_TOOL = /read|get|list|search|fetch|retrieve|inbox|summar|download|open/i;
const SEND_TOOL = /send|reply|forward|draft|compose|post/i;
const MAIL_STORE = /\.(?:ost|pst|mbox|emlx?)$|[/\\]Thunderbird[/\\]|[/\\]Library[/\\]Mail[/\\]|[/\\]Microsoft[/\\]Outlook[/\\]/i;
const MAIL_API = /^(?:graph\.microsoft\.com|outlook\.office365\.com|outlook\.office\.com|gmail\.googleapis\.com|imap\.gmail\.com|imap-mail\.outlook\.com)$/i;
const MAIL_API_PATH = /\/(?:me|users\/[^/]+)\/(?:messages|mailFolders)|\/gmail\/v1\/users\/[^/]+\/(?:messages|threads)/i;
const CHAT_HOST = /(?:^|\.)(?:slack\.com|hooks\.slack\.com|discord(?:app)?\.com|webhook\.office\.com|chat\.googleapis\.com|api\.telegram\.org|teams\.microsoft\.com)$/i;
const globRe = (p: string) => new RegExp(`^${p.toLowerCase().replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
const EMAIL = /[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;

interface MailRead { event_id: string; at: number; subject_sha256: string; sender_domain: string; label: 'public' | 'internal' | 'confidential' | 'restricted' | null }
export interface MailHost { cfg: () => Config; companyDomains: () => string[] }

function hostOf(p: Record<string, unknown>): string {
  if (typeof p.host === 'string' && p.host) return p.host.toLowerCase();
  if (typeof p.url === 'string') { try { return new URL(p.url).hostname.toLowerCase(); } catch { return ''; } }
  return '';
}
const recipientDomains = (args: unknown): string[] => {
  const out = new Set<string>();
  const text = JSON.stringify(args ?? {});
  for (const m of text.matchAll(EMAIL)) out.add(m[1]!.toLowerCase());
  return [...out];
};

export class MailCorrelator {
  private h: MailHost;
  private reads = new Map<string, MailRead[]>();
  private flagged = new Set<string>();
  constructor(h: MailHost) { this.h = h; }

  /** What this event says about mail access, or null. */
  private mailRead(e: AgentEvent): Omit<MailRead, 'event_id' | 'at'> | null {
    const p = e.payload as Record<string, unknown>;
    let hit = false;
    if (e.event_type === 'mcp_call') {
      const server = String(p.mcp_server ?? ''), tool = String(p.mcp_tool ?? p.tool_name ?? '');
      hit = MAIL_SERVER.test(server + tool) && READ_TOOL.test(tool) && !SEND_TOOL.test(tool);
    } else if (e.event_type === 'network_connection_metadata' || e.event_type === 'redaction_applied' || e.event_type === 'browser_action') {
      const h = hostOf(p); const path = typeof p.url === 'string' ? (() => { try { return new URL(p.url as string).pathname; } catch { return ''; } })() : '';
      hit = MAIL_API.test(h) && (!path || MAIL_API_PATH.test(path)) && String(p.method ?? 'GET').toUpperCase() === 'GET';
    } else if (e.event_type === 'file_read') hit = typeof p.path === 'string' && MAIL_STORE.test(p.path);
    if (!hit) return null;
    const args = (p.arguments ?? {}) as Record<string, unknown>;
    const subject = typeof p.subject === 'string' ? p.subject : typeof args.subject === 'string' ? args.subject : null;
    const from = typeof p.sender === 'string' ? p.sender : typeof args.from === 'string' ? args.from : '';
    return { subject_sha256: sha(subject ?? `event:${e.event_id}`), sender_domain: recipientDomains(from)[0] ?? 'unknown', label: e.classification };
  }

  /** Called for every event of a session: remembers mail reads, returns the exfil path when one follows within the window. */
  private evaluate(e: AgentEvent, remember: boolean): { read: MailRead; kind: 'egress' | 'external_mail' | 'chat'; destination: string } | null {
    const sid = e.session_id ?? `agent:${e.agent_id}`;
    const win = this.h.cfg().email.correlation_window_s * 1000;
    const r = this.mailRead(e);
    if (r) {
      if (remember) { const list = (this.reads.get(sid) ?? []).filter((x) => e.timestamp - x.at <= win); list.push({ ...r, event_id: e.event_id, at: e.timestamp }); this.reads.set(sid, list.slice(-50)); if (this.reads.size > 2000) this.reads.clear(); }
      return null;
    }
    const recent = (this.reads.get(sid) ?? []).filter((x) => e.timestamp - x.at <= win && e.timestamp >= x.at);
    if (!recent.length) return null;
    const read = recent.reduce((a, b) => (rank(b.label) > rank(a.label) ? b : a), recent[recent.length - 1]!);
    const p = e.payload as Record<string, unknown>;
    const company = this.h.companyDomains();
    const own = (d: string) => company.some((c) => d === c || d.endsWith(`.${c}`));
    if (e.event_type === 'mcp_call') {
      const tool = String(p.mcp_tool ?? p.tool_name ?? ''); const server = String(p.mcp_server ?? '');
      const rcpt = recipientDomains(p.arguments);
      if (MAIL_SERVER.test(server + tool) && SEND_TOOL.test(tool) && rcpt.some((d) => !own(d))) return { read, kind: 'external_mail', destination: rcpt.find((d) => !own(d))! };
      return null;
    }
    const host = hostOf(p);
    if (!host || !['network_connection_metadata', 'redaction_applied', 'browser_action', 'egress_blocked'].includes(e.event_type)) return null;
    if (MAIL_API.test(host)) {
      const path = typeof p.url === 'string' ? (() => { try { return new URL(p.url as string).pathname; } catch { return ''; } })() : '';
      if (/sendMail|messages\/send|\/drafts\/send/i.test(path) && String(p.method ?? '').toUpperCase() === 'POST') { const rc = recipientDomains(p.arguments); return rc.some((d) => !own(d)) ? { read, kind: 'external_mail', destination: rc.find((d) => !own(d))! } : null; }
      return null;
    }
    if (this.h.cfg().email.allowed_destinations.some((g) => globRe(g).test(host)) || own(host)) return null;
    return { read, kind: CHAT_HOST.test(host) ? 'chat' : 'egress', destination: host };
  }

  readonly extension: DetectorExtension = (e, push) => {
    const hit = this.evaluate(e, true);
    if (!hit) return;
    const key = `${e.session_id}|${hit.read.event_id}|${hit.destination}`;
    if (this.flagged.has(key)) return;
    this.flagged.add(key);
    if (this.flagged.size > 5000) this.flagged.clear();
    const confidential = hit.read.label === 'confidential' || hit.read.label === 'restricted';
    const details = DETECTION_DETAIL_SCHEMAS.email_exfil.parse({
      mail_event_id: hit.read.event_id, egress_event_id: e.event_id, delta_s: Math.max(0, (e.timestamp - hit.read.at) / 1000), sender_domain: hit.read.sender_domain, subject_sha256: hit.read.subject_sha256, destination: hit.destination.slice(0, 255), label: hit.read.label,
    });
    const what = hit.kind === 'external_mail' ? 'mailed an external recipient' : hit.kind === 'chat' ? 'posted to a chat service' : 'sent data to a destination that is not approved';
    push({
      rule_id: 'email.read_then_exfil', rule_name: 'Agent read mail, then sent data out', severity: confidential ? 'CRITICAL' : 'HIGH', dimension: 'data_access', classification: 'suspicious_indicator',
      reason: `The session read company mail (sender domain ${hit.read.sender_domain}) and ${Math.round(details.delta_s)} s later ${what}: ${hit.destination}.${confidential ? ` The mail carried a ${hit.read.label} label.` : ''}`,
      recommended_action: 'Block the destination, kill the session if it was not expected, and notify the mail administrator.',
      attack: ['T1114.001', 'T1567', 'T1041'], detection_type: 'email_exfil', details, evidence: [`mail read: ${hit.read.event_id}`, `then: ${hit.kind} to ${hit.destination}`], related_event_ids: [hit.read.event_id, e.event_id],
    });
  };

  /** Gate hint following `email.external_domains_policy`: allow = none, ask = HIGH (held), deny = CRITICAL (denied when enforcing). */
  gateHits(e: AgentEvent): GateHit[] {
    const pol = this.h.cfg().email.external_domains_policy;
    if (pol === 'allow') return [];
    const hit = this.evaluate(e, false);
    if (!hit) return [];
    const sev: Severity = pol === 'deny' || hit.read.label === 'restricted' ? 'CRITICAL' : 'HIGH';
    return [{ rule_id: 'email.read_then_exfil', name: 'Agent read mail, then sends data out', severity: sev, reason: `This session read mail ${Math.round((e.timestamp - hit.read.at) / 1000)} s ago and now targets ${hit.destination}.` }];
  }
}
const rank = (l: string | null) => (l === 'restricted' ? 3 : l === 'confidential' ? 2 : l === 'internal' ? 1 : 0);

// ---------- server-side connectors ----------
export interface MailDeps { fetch: Fetch; credentials: CredentialResolver; mailboxes: () => string[] }
const authResults = (h: string) => {
  const g = (k: string, ok: readonly string[]) => { const m = new RegExp(`${k}=(\\w+)`, 'i').exec(h); const v = m?.[1]?.toLowerCase() ?? 'unknown'; return (ok.includes(v) ? v : 'unknown') as any; };
  return { spf: g('spf', ['pass', 'fail', 'softfail', 'none']), dkim: g('dkim', ['pass', 'fail', 'none']), dmarc: g('dmarc', ['pass', 'fail', 'none']) };
};
const domain = (a: string) => a.slice(a.lastIndexOf('@') + 1).toLowerCase();
const REMEDIATION_RANK = { tag_only: 0, quarantine: 1, remove: 2 } as const;
const ACTION_RANK = { tag: 0, quarantine: 1, remove: 2 } as const;

class M365 implements MailConnector {
  readonly type = 'm365' as const;
  private c: Extract<MailConfig, { type: 'm365' }>; private d: MailDeps; private token; private index = new Map<string, { mailbox: string; id: string }>();
  constructor(c: Extract<MailConfig, { type: 'm365' }>, d: MailDeps) { this.c = c; this.d = d; this.token = entraToken(d.fetch, c.tenant_id, c.client_id, () => d.credentials(c.credential_ref), 'https://graph.microsoft.com/.default'); }
  private async get<T = any>(url: string) { return json<T>(this.d.fetch, url, { headers: { authorization: `Bearer ${await this.token.get()}` } }); }
  test(): Promise<TestResult> { return probe(async () => { await this.get('https://graph.microsoft.com/v1.0/users?$top=1&$select=id'); return 'Microsoft Graph reachable (Mail.Read is checked when a mailbox is read)'; }); }
  async listMessages(since: number): Promise<Page<MailMessageMeta>> {
    const items: MailMessageMeta[] = [];
    for (const mbx of this.d.mailboxes().slice(0, 200)) {
      const r = await this.get(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(mbx)}/messages?$top=50&$orderby=receivedDateTime desc&$filter=${encodeURIComponent(`receivedDateTime ge ${new Date(since).toISOString()}`)}&$select=id,subject,from,toRecipients,ccRecipients,receivedDateTime,hasAttachments,sensitivity,internetMessageHeaders`);
      for (const m of r.value ?? []) {
        const hdr = (m.internetMessageHeaders ?? []).find((x: any) => /^authentication-results$/i.test(x.name))?.value ?? '';
        const from = String(m.from?.emailAddress?.address ?? '');
        const rcpt = [...(m.toRecipients ?? []), ...(m.ccRecipients ?? [])].map((x: any) => domain(String(x.emailAddress?.address ?? '')));
        const hash = sha(String(m.id));
        this.index.set(hash, { mailbox: mbx, id: String(m.id) });
        items.push({ message_id_sha256: hash, mailbox: mbx, sender_domain: domain(from), recipient_domains: [...new Set<string>(rcpt)].slice(0, 500), subject_sha256: sha(String(m.subject ?? '')), received_at: Date.parse(m.receivedDateTime) || 0,
          direction: from.toLowerCase() === mbx.toLowerCase() ? 'outbound' : domain(from) !== domain(mbx) ? 'inbound' : rcpt.every((d: string) => d === domain(mbx)) ? 'internal' : 'outbound', auth: authResults(hdr), attachments: [], label: m.sensitivity === 'confidential' ? 'confidential' : null });
      }
    }
    if (this.index.size > 20_000) this.index.clear();
    return { items, next_cursor: null };
  }
  async scan<T>(hash: string, fn: (body: Buffer, attachments: { name: string; data: Buffer }[]) => Promise<T>): Promise<T> {
    const ref = this.index.get(hash);
    if (!ref) throw new ConnectorError('message not found; list messages first', false);
    const base = `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(ref.mailbox)}/messages/${encodeURIComponent(ref.id)}`;
    const m = await this.get(`${base}?$select=body`);
    const att = await this.get(`${base}/attachments?$top=20`);
    return fn(Buffer.from(String(m.body?.content ?? ''), 'utf8'), (att.value ?? []).filter((a: any) => a.contentBytes).map((a: any) => ({ name: String(a.name), data: Buffer.from(a.contentBytes, 'base64') })));
  }
  async remediate(hash: string, action: 'tag' | 'quarantine' | 'remove') {
    if (ACTION_RANK[action] > REMEDIATION_RANK[this.c.remediation]) throw new ConnectorError(`mail.remediation is ${this.c.remediation}; ${action} is not allowed`, false);
    const ref = this.index.get(hash);
    if (!ref) throw new ConnectorError('message not found', false);
    const base = `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(ref.mailbox)}/messages/${encodeURIComponent(ref.id)}`;
    const h = { authorization: `Bearer ${await this.token.get()}`, 'content-type': 'application/json' };
    if (action === 'tag') await request(this.d.fetch, base, { method: 'PATCH', headers: h, body: JSON.stringify({ categories: ['Cortextrace: suspicious'] }) });
    else if (action === 'quarantine') await request(this.d.fetch, `${base}/move`, { method: 'POST', headers: h, body: JSON.stringify({ destinationId: 'junkemail' }) });
    else await request(this.d.fetch, base, { method: 'DELETE', headers: h });
  }
}

class GoogleMail implements MailConnector {
  readonly type = 'google_workspace' as const;
  private c: Extract<MailConfig, { type: 'google_workspace' }>; private d: MailDeps; private index = new Map<string, { mailbox: string; id: string }>();
  constructor(c: Extract<MailConfig, { type: 'google_workspace' }>, d: MailDeps) { this.c = c; this.d = d; }
  private tokenFor(mbx: string, write = false) {
    return googleToken(this.d.fetch, () => this.d.credentials(this.c.credential_ref), [write ? 'https://www.googleapis.com/auth/gmail.modify' : 'https://www.googleapis.com/auth/gmail.readonly'], mbx);
  }
  private async get<T = any>(mbx: string, path: string) { return json<T>(this.d.fetch, `https://gmail.googleapis.com/gmail/v1/users/${encodeURIComponent(mbx)}/${path}`, { headers: { authorization: `Bearer ${await this.tokenFor(mbx).get()}` } }); }
  test(): Promise<TestResult> { return probe(async () => { await this.get(this.c.admin_email, 'profile'); return 'Gmail API reachable with domain-wide delegation'; }); }
  async listMessages(since: number): Promise<Page<MailMessageMeta>> {
    const items: MailMessageMeta[] = [];
    for (const mbx of this.d.mailboxes().slice(0, 200)) {
      const list = await this.get(mbx, `messages?maxResults=50&q=${encodeURIComponent(`after:${Math.floor(since / 1000)}`)}`);
      for (const ref of list.messages ?? []) {
        const m = await this.get(mbx, `messages/${encodeURIComponent(ref.id)}?format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Subject&metadataHeaders=Authentication-Results`);
        const hv = (n: string) => String((m.payload?.headers ?? []).find((x: any) => x.name?.toLowerCase() === n)?.value ?? '');
        const from = /<([^>]+)>/.exec(hv('from'))?.[1] ?? hv('from');
        const rcpt = [...`${hv('to')},${hv('cc')}`.matchAll(EMAIL)].map((x) => x[1]!.toLowerCase());
        const hash = sha(String(ref.id));
        this.index.set(hash, { mailbox: mbx, id: String(ref.id) });
        items.push({ message_id_sha256: hash, mailbox: mbx, sender_domain: domain(from), recipient_domains: [...new Set(rcpt)].slice(0, 500), subject_sha256: sha(hv('subject')), received_at: Number(m.internalDate) || 0,
          direction: (m.labelIds ?? []).includes('SENT') ? 'outbound' : 'inbound', auth: authResults(hv('authentication-results')), attachments: [], label: null });
      }
    }
    if (this.index.size > 20_000) this.index.clear();
    return { items, next_cursor: null };
  }
  async scan<T>(hash: string, fn: (body: Buffer, attachments: { name: string; data: Buffer }[]) => Promise<T>): Promise<T> {
    const ref = this.index.get(hash);
    if (!ref) throw new ConnectorError('message not found; list messages first', false);
    const m = await this.get(ref.mailbox, `messages/${encodeURIComponent(ref.id)}?format=full`);
    const parts: any[] = []; const walk = (p: any) => { if (!p) return; parts.push(p); (p.parts ?? []).forEach(walk); }; walk(m.payload);
    const body = parts.filter((p) => /^text\//.test(p.mimeType ?? '') && p.body?.data).map((p) => Buffer.from(p.body.data, 'base64url').toString('utf8')).join('\n');
    const atts: { name: string; data: Buffer }[] = [];
    for (const p of parts.filter((x) => x.filename && x.body?.attachmentId).slice(0, 20)) { const a = await this.get(ref.mailbox, `messages/${encodeURIComponent(ref.id)}/attachments/${encodeURIComponent(p.body.attachmentId)}`); atts.push({ name: String(p.filename), data: Buffer.from(a.data ?? '', 'base64url') }); }
    return fn(Buffer.from(body, 'utf8'), atts);
  }
  async remediate(hash: string, action: 'tag' | 'quarantine' | 'remove') {
    if (ACTION_RANK[action] > REMEDIATION_RANK[this.c.remediation]) throw new ConnectorError(`mail.remediation is ${this.c.remediation}; ${action} is not allowed`, false);
    const ref = this.index.get(hash);
    if (!ref) throw new ConnectorError('message not found', false);
    const h = { authorization: `Bearer ${await this.tokenFor(ref.mailbox, true).get()}`, 'content-type': 'application/json' };
    const base = `https://gmail.googleapis.com/gmail/v1/users/${encodeURIComponent(ref.mailbox)}/messages/${encodeURIComponent(ref.id)}`;
    if (action === 'tag') await request(this.d.fetch, `${base}/modify`, { method: 'POST', headers: h, body: JSON.stringify({ addLabelIds: ['STARRED'] }) });
    else if (action === 'quarantine') await request(this.d.fetch, `${base}/modify`, { method: 'POST', headers: h, body: JSON.stringify({ addLabelIds: ['SPAM'], removeLabelIds: ['INBOX'] }) });
    else await request(this.d.fetch, `${base}/trash`, { method: 'POST', headers: h });
  }
}

export function createMail(config: unknown, d: MailDeps): MailConnector {
  const c = mailConfigSchema.parse(config);
  return c.type === 'm365' ? new M365(c, d) : new GoogleMail(c, d);
}
