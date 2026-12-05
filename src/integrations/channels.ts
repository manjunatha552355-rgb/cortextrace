// Item 26: notification channels (Jira, ServiceNow, PagerDuty, Opsgenie, Slack, Teams, Google Chat, SMTP email).
// Thin fetch calls shaped after each vendor's documented REST API. Credentials arrive by reference and are resolved at
// call time. Messages are built by the caller from AlertMessage (already redacted); channels never see raw events.
import { connect as netConnect, type Socket } from 'node:net';
import { connect as tlsConnect, type ConnectionOptions } from 'node:tls';
import { createHash } from 'node:crypto';
import {
  CALLBACK_REPLAY_WINDOW_S, channelConfigSchema, type AlertMessage, type ApprovalCard, type CallbackResult, type ChannelConfig, type InboundRequest, type InteractiveChannel,
  type NotificationChannel, type TestResult,
} from '../contracts/connectors.ts';
import { ConnectorError, entraToken, googleToken, hmacHex, json, probe, request, safeEqual, verifyJwtRS256, type CredentialResolver, type Fetch } from './net.ts';

export interface ChannelDeps { fetch: Fetch; credentials: CredentialResolver; tls?: ConnectionOptions; /** idle limit of an SMTP connection and the longest wait for one reply (default 15 s) */ smtp_timeout_ms?: number }
type Cfg<T extends ChannelConfig['type']> = Extract<ChannelConfig, { type: T }>;

const basic = (v: string) => `Basic ${Buffer.from(v).toString('base64')}`;
const sevEmoji = { INFO: 'info', LOW: 'low', MEDIUM: 'medium', HIGH: 'HIGH', CRITICAL: 'CRITICAL' } as const;
/** Severity is text, never colour alone. */
export const headline = (m: AlertMessage) => `[${sevEmoji[m.severity]}] ${m.title}`;
export const bodyText = (m: AlertMessage) => `What happened: ${m.what}\nWhy it matters: ${m.why}\nNext step: ${m.next}\n${m.console_url}`;
const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const SEV_NUM = { INFO: 5, LOW: 4, MEDIUM: 3, HIGH: 2, CRITICAL: 1 } as const;

// ---------- Jira ----------
class Jira implements NotificationChannel {
  readonly type = 'jira' as const;
  private c: Cfg<'jira'>; private d: ChannelDeps;
  constructor(c: Cfg<'jira'>, d: ChannelDeps) { this.c = c; this.d = d; }
  private async h() { return { authorization: basic(await this.d.credentials(this.c.credential_ref)), 'content-type': 'application/json', accept: 'application/json' }; }
  private u(p: string) { return new URL(p, this.c.base_url).toString(); }
  private adf(text: string) { return { type: 'doc', version: 1, content: text.split('\n').map((t) => ({ type: 'paragraph', content: t ? [{ type: 'text', text: t }] : [] })) }; }
  test() { return probe(async () => { const me = await json(this.d.fetch, this.u('/rest/api/3/myself'), { headers: await this.h() }); await json(this.d.fetch, this.u(`/rest/api/3/project/${encodeURIComponent(this.c.project_key)}`), { headers: await this.h() }); return `Jira reachable as ${String(me.displayName ?? 'the service account')}; project ${this.c.project_key} found`; }); }
  async deliver(m: AlertMessage) {
    const key = m.incident_id ?? m.alert_id;
    const label = `cortextrace-${key}`;
    // idempotent by incident id: look for an existing ticket first
    const found = await json(this.d.fetch, this.u(`/rest/api/3/search?jql=${encodeURIComponent(`project = "${this.c.project_key}" AND labels = "${label}"`)}&fields=key&maxResults=1`), { headers: await this.h() });
    if (found.issues?.[0]?.key) return { external_ref: String(found.issues[0].key) };
    const r = await json(this.d.fetch, this.u('/rest/api/3/issue'), { method: 'POST', headers: await this.h(), body: JSON.stringify({ fields: {
      project: { key: this.c.project_key }, issuetype: { name: this.c.issue_type }, summary: headline(m).slice(0, 250), description: this.adf(bodyText(m)), labels: ['cortextrace', label, ...m.tags.map((t) => t.replace(/\s+/g, '_'))].slice(0, 20),
    } }) });
    return { external_ref: String(r.key) };
  }
  async update(ref: string, m: AlertMessage) {
    await request(this.d.fetch, this.u(`/rest/api/3/issue/${encodeURIComponent(ref)}/comment`), { method: 'POST', headers: await this.h(), body: JSON.stringify({ body: this.adf(`New evidence (${m.severity}): ${m.what}`) }) });
  }
  async resolve(ref: string) {
    const t = await json(this.d.fetch, this.u(`/rest/api/3/issue/${encodeURIComponent(ref)}/transitions`), { headers: await this.h() });
    const done = (t.transitions ?? []).find((x: any) => x.to?.statusCategory?.key === 'done');
    if (!done) return;
    await request(this.d.fetch, this.u(`/rest/api/3/issue/${encodeURIComponent(ref)}/transitions`), { method: 'POST', headers: await this.h(), body: JSON.stringify({ transition: { id: done.id } }) });
  }
  /** Jira webhook signed with the secret (`X-Hub-Signature: sha256=<hex>`); a done status category closes the incident. */
  async verifyCallback(req: InboundRequest): Promise<CallbackResult | null> {
    const sig = req.headers['x-hub-signature'];
    if (!sig || !safeEqual(sig, `sha256=${hmacHex(await this.d.credentials(this.c.webhook_secret_ref), req.rawBody)}`)) return null;
    try {
      const b = JSON.parse(req.rawBody.toString('utf8'));
      const label = (b.issue?.fields?.labels ?? []).find((l: string) => l.startsWith('cortextrace-'));
      if (!label || !b.issue?.key) return null;
      const closed = b.issue.fields?.status?.statusCategory?.key === 'done';
      return { action: closed ? 'ticket_closed' : 'ticket_updated', target_id: label.slice('cortextrace-'.length), external_actor_id: String(b.user?.accountId ?? 'jira'), token_id: null, reason: null, external_ref: String(b.issue.key) };
    } catch { return null; }
  }
}

// ---------- ServiceNow ----------
class ServiceNow implements NotificationChannel {
  readonly type = 'servicenow' as const;
  private c: Cfg<'servicenow'>; private d: ChannelDeps;
  constructor(c: Cfg<'servicenow'>, d: ChannelDeps) { this.c = c; this.d = d; }
  private async h() { return { authorization: basic(await this.d.credentials(this.c.credential_ref)), 'content-type': 'application/json', accept: 'application/json' }; }
  private u(p: string) { return new URL(p, this.c.instance_url).toString(); }
  private tbl() { return `/api/now/table/${encodeURIComponent(this.c.table)}`; }
  test() { return probe(async () => { await json(this.d.fetch, this.u(`${this.tbl()}?sysparm_limit=1&sysparm_fields=sys_id`), { headers: await this.h() }); return `ServiceNow table ${this.c.table} readable`; }); }
  async deliver(m: AlertMessage) {
    const corr = `cortextrace-${m.incident_id ?? m.alert_id}`;
    const found = await json(this.d.fetch, this.u(`${this.tbl()}?sysparm_query=${encodeURIComponent(`correlation_id=${corr}`)}&sysparm_limit=1&sysparm_fields=sys_id`), { headers: await this.h() });
    if (found.result?.[0]?.sys_id) return { external_ref: String(found.result[0].sys_id) };
    const urgency = String(Math.min(3, Math.max(1, SEV_NUM[m.severity] <= 2 ? 1 : SEV_NUM[m.severity] === 3 ? 2 : 3)));
    const r = await json(this.d.fetch, this.u(this.tbl()), { method: 'POST', headers: await this.h(), body: JSON.stringify({ short_description: headline(m).slice(0, 160), description: bodyText(m), urgency, impact: urgency, correlation_id: corr, ...(this.c.assignment_group ? { assignment_group: this.c.assignment_group } : {}) }) });
    return { external_ref: String(r.result?.sys_id) };
  }
  async update(ref: string, m: AlertMessage) {
    await request(this.d.fetch, this.u(`${this.tbl()}/${encodeURIComponent(ref)}`), { method: 'PATCH', headers: await this.h(), body: JSON.stringify({ work_notes: `New evidence (${m.severity}): ${m.what}` }) });
  }
  async resolve(ref: string) {
    await request(this.d.fetch, this.u(`${this.tbl()}/${encodeURIComponent(ref)}`), { method: 'PATCH', headers: await this.h(), body: JSON.stringify({ state: '6', close_notes: 'Resolved in Cortextrace' }) });
  }
  /** ServiceNow business rule posts {correlation_id, state, sys_id} with `X-Cortextrace-Signature: sha256=<hmac>`. */
  async verifyCallback(req: InboundRequest): Promise<CallbackResult | null> {
    const sig = req.headers['x-cortextrace-signature'];
    if (!sig || !safeEqual(sig, `sha256=${hmacHex(await this.d.credentials(this.c.webhook_secret_ref), req.rawBody)}`)) return null;
    try {
      const b = JSON.parse(req.rawBody.toString('utf8'));
      if (typeof b.correlation_id !== 'string' || !b.correlation_id.startsWith('cortextrace-')) return null;
      const closed = ['6', '7', 'resolved', 'closed'].includes(String(b.state).toLowerCase());
      return { action: closed ? 'ticket_closed' : 'ticket_updated', target_id: b.correlation_id.slice('cortextrace-'.length), external_actor_id: String(b.updated_by ?? 'servicenow'), token_id: null, reason: null, external_ref: String(b.sys_id ?? '') || null };
    } catch { return null; }
  }
}

// ---------- PagerDuty (Events API v2) ----------
class PagerDuty implements NotificationChannel {
  readonly type = 'pagerduty' as const;
  private c: Cfg<'pagerduty'>; private d: ChannelDeps;
  constructor(c: Cfg<'pagerduty'>, d: ChannelDeps) { this.c = c; this.d = d; }
  private async event(action: 'trigger' | 'resolve' | 'acknowledge', key: string, m?: AlertMessage) {
    const routing_key = await this.d.credentials(this.c.routing_key_ref);
    const pd = m ? { summary: headline(m).slice(0, 1024), source: 'cortextrace', severity: m.severity === 'CRITICAL' ? 'critical' : m.severity === 'HIGH' ? 'error' : m.severity === 'MEDIUM' ? 'warning' : 'info', custom_details: { what: m.what, why: m.why, next: m.next } } : undefined;
    return json(this.d.fetch, 'https://events.pagerduty.com/v2/enqueue', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ routing_key, event_action: action, dedup_key: key, ...(pd ? { payload: pd, links: [{ href: m!.console_url, text: 'Open in Cortextrace' }] } : {}) }) });
  }
  test() { return probe(async () => { await this.d.credentials(this.c.routing_key_ref); return 'routing key resolved (a test page is not sent; use "Send test alert" to page)'; }); }
  async deliver(m: AlertMessage) { const key = `cortextrace-${m.incident_id ?? m.alert_id}`; await this.event('trigger', key, m); return { external_ref: key }; }
  async update(ref: string, m: AlertMessage) { await this.event('trigger', ref, m); }
  async resolve(ref: string) { await this.event('resolve', ref); }
}

// ---------- Opsgenie ----------
class Opsgenie implements NotificationChannel {
  readonly type = 'opsgenie' as const;
  private c: Cfg<'opsgenie'>; private d: ChannelDeps;
  constructor(c: Cfg<'opsgenie'>, d: ChannelDeps) { this.c = c; this.d = d; }
  private base() { return this.c.region === 'eu' ? 'https://api.eu.opsgenie.com' : 'https://api.opsgenie.com'; }
  private async h() { return { authorization: `GenieKey ${await this.d.credentials(this.c.credential_ref)}`, 'content-type': 'application/json' }; }
  test() { return probe(async () => { await json(this.d.fetch, `${this.base()}/v2/account`, { headers: await this.h() }); return 'Opsgenie account reachable'; }); }
  async deliver(m: AlertMessage) {
    const alias = `cortextrace-${m.incident_id ?? m.alert_id}`;
    await request(this.d.fetch, `${this.base()}/v2/alerts`, { method: 'POST', headers: await this.h(), body: JSON.stringify({ message: headline(m).slice(0, 130), alias, description: bodyText(m).slice(0, 15000), priority: `P${Math.min(5, SEV_NUM[m.severity])}`, tags: m.tags.slice(0, 20), source: 'cortextrace' }) });
    return { external_ref: alias };
  }
  async update(ref: string, m: AlertMessage) {
    await request(this.d.fetch, `${this.base()}/v2/alerts/${encodeURIComponent(ref)}/notes?identifierType=alias`, { method: 'POST', headers: await this.h(), body: JSON.stringify({ note: `New evidence (${m.severity}): ${m.what}`.slice(0, 25000) }) });
  }
  async resolve(ref: string) {
    await request(this.d.fetch, `${this.base()}/v2/alerts/${encodeURIComponent(ref)}/close?identifierType=alias`, { method: 'POST', headers: await this.h(), body: JSON.stringify({ note: 'Resolved in Cortextrace' }) });
  }
}

// ---------- Slack ----------
const slackBlocks = (title: string, lines: string[], buttons: { id: string; text: string; value: string; style?: 'primary' | 'danger' }[] = []) => [
  { type: 'header', text: { type: 'plain_text', text: title.slice(0, 150) } },
  { type: 'section', text: { type: 'mrkdwn', text: lines.join('\n').slice(0, 2900) } },
  ...(buttons.length ? [{ type: 'actions', elements: buttons.map((b) => ({ type: 'button', action_id: b.id, text: { type: 'plain_text', text: b.text }, value: b.value, ...(b.style ? { style: b.style } : {}) })) }] : []),
];
class Slack implements InteractiveChannel {
  readonly type = 'slack' as const;
  private c: Cfg<'slack'>; private d: ChannelDeps;
  constructor(c: Cfg<'slack'>, d: ChannelDeps) { this.c = c; this.d = d; }
  private async api(method: string, body: Record<string, unknown>) {
    const r = await json(this.d.fetch, `https://slack.com/api/${method}`, { method: 'POST', headers: { authorization: `Bearer ${await this.d.credentials(this.c.bot_token_ref)}`, 'content-type': 'application/json; charset=utf-8' }, body: JSON.stringify(body) });
    if (!r.ok) {
      const broken = ['channel_not_found', 'not_in_channel', 'is_archived', 'account_inactive', 'invalid_auth', 'token_revoked', 'app_uninstalled'].includes(String(r.error));
      throw new ConnectorError(`Slack ${method}: ${String(r.error)}${broken ? ' (the app was removed or lost access; reconnect it)' : ''}`, !broken && r.error === 'ratelimited', broken ? 401 : null);
    }
    return r;
  }
  test() { return probe(async () => { const a = await this.api('auth.test', {}); return `Slack workspace ${String(a.team ?? this.c.team_id)} reachable as ${String(a.user ?? 'the app')}`; }); }
  async deliver(m: AlertMessage) {
    const r = await this.api('chat.postMessage', { channel: this.c.channel_id, text: headline(m), blocks: slackBlocks(headline(m), [`*What happened:* ${m.what}`, `*Why it matters:* ${m.why}`, `*Next step:* ${m.next}`, `<${m.console_url}|Open in Cortextrace>`], this.c.interactive ? [{ id: 'acknowledge', text: 'Acknowledge', value: `ack:${m.alert_id}` }] : []) });
    return { external_ref: `${String(r.channel)}:${String(r.ts)}` };
  }
  async update(ref: string, m: AlertMessage) { const [channel, ts] = ref.split(':'); await this.api('chat.update', { channel, ts, text: headline(m), blocks: slackBlocks(headline(m), [`*What happened:* ${m.what}`, `*Why it matters:* ${m.why}`, `*Next step:* ${m.next}`]) }); }
  async resolve(ref: string) { const [channel, ts] = ref.split(':'); await this.api('chat.postMessage', { channel, thread_ts: ts, text: 'Resolved in Cortextrace.' }); }
  async sendApproval(card: ApprovalCard) {
    const t = card.action_tokens;
    const btn = [{ id: 'approve', text: 'Approve', value: t.approve, style: 'primary' as const }, { id: 'deny', text: 'Deny', value: t.deny, style: 'danger' as const }, ...(t.kill_session ? [{ id: 'kill_session', text: 'Kill session', value: t.kill_session, style: 'danger' as const }] : [])];
    const title = `[${card.severity}] Approval needed: ${card.agent}`;
    const r = await this.api('chat.postMessage', { channel: this.c.channel_id, text: title, blocks: slackBlocks(title, [`*What:* ${card.what}`, `*Why:* ${card.why}`, `*Device:* ${card.device}${card.user ? `  *User:* ${card.user}` : ''}`, `Expires <!date^${Math.floor(card.expires_at / 1000)}^{time}|soon>`], btn) });
    return { external_ref: `${String(r.channel)}:${String(r.ts)}` };
  }
  /** Slack v0 signing: HMAC-SHA256 over `v0:<timestamp>:<raw body>`, 5-minute replay window. */
  async verifyCallback(req: InboundRequest): Promise<CallbackResult | null> {
    const ts = Number(req.headers['x-slack-request-timestamp']);
    const sig = req.headers['x-slack-signature'];
    if (!Number.isFinite(ts) || !sig || Math.abs(req.receivedAt / 1000 - ts) > CALLBACK_REPLAY_WINDOW_S) return null;
    const secret = await this.d.credentials(this.c.signing_secret_ref);
    if (!safeEqual(sig, `v0=${hmacHex(secret, `v0:${ts}:${req.rawBody.toString('utf8')}`)}`)) return null;
    try {
      const p = JSON.parse(new URLSearchParams(req.rawBody.toString('utf8')).get('payload') ?? '');
      if (p.type !== 'block_actions' || p.team?.id !== this.c.team_id) return null;
      const a = p.actions?.[0];
      const actor = String(p.user?.id ?? '');
      if (!a || !actor) return null;
      if (a.action_id === 'acknowledge' && String(a.value).startsWith('ack:')) return { action: 'acknowledge', target_id: String(a.value).slice(4), external_actor_id: actor, token_id: null, reason: null, external_ref: null };
      if (!['approve', 'deny', 'kill_session'].includes(a.action_id) || typeof a.value !== 'string') return null;
      return { action: a.action_id, target_id: '', external_actor_id: actor, token_id: sha(a.value), reason: null, external_ref: null };
    } catch { return null; }
  }
}

// ---------- Microsoft Teams (Bot Framework) ----------
class Teams implements InteractiveChannel {
  readonly type = 'teams' as const;
  private c: Cfg<'teams'>; private d: ChannelDeps; private token; private jwks: { at: number; keys: any } | null = null;
  constructor(c: Cfg<'teams'>, d: ChannelDeps) {
    this.c = c; this.d = d;
    this.token = entraToken(d.fetch, c.tenant_id, c.app_id, () => d.credentials(c.credential_ref), 'https://api.botframework.com/.default');
  }
  /** conversation_ref is `<serviceUrl>#<conversationId>` */
  private conv() { const i = this.c.conversation_ref.indexOf('#'); if (i < 1) throw new ConnectorError('conversation_ref must be <serviceUrl>#<conversationId>', false); return { url: this.c.conversation_ref.slice(0, i).replace(/\/$/, ''), id: this.c.conversation_ref.slice(i + 1) }; }
  private card(title: string, lines: string[], actions: { title: string; data: Record<string, unknown>; style?: string }[]) {
    return { type: 'AdaptiveCard', version: '1.4', body: [{ type: 'TextBlock', text: title, weight: 'Bolder', size: 'Medium', wrap: true }, ...lines.map((t) => ({ type: 'TextBlock', text: t, wrap: true }))], actions: actions.map((a) => ({ type: 'Action.Submit', title: a.title, data: a.data, ...(a.style ? { style: a.style } : {}) })) };
  }
  private async post(card: unknown) {
    const { url, id } = this.conv();
    const r = await json(this.d.fetch, `${url}/v3/conversations/${encodeURIComponent(id)}/activities`, { method: 'POST', headers: { authorization: `Bearer ${await this.token.get()}`, 'content-type': 'application/json' }, body: JSON.stringify({ type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: card }] }) });
    return { external_ref: String(r.id ?? id) };
  }
  test() { return probe(async () => { await this.token.get(); this.conv(); return 'bot token issued; conversation reference parsed (the bot must be installed in the team)'; }); }
  deliver(m: AlertMessage) { return this.post(this.card(headline(m), [`What happened: ${m.what}`, `Why it matters: ${m.why}`, `Next step: ${m.next}`, m.console_url], [])); }
  sendApproval(card: ApprovalCard) {
    const t = card.action_tokens;
    return this.post(this.card(`[${card.severity}] Approval needed: ${card.agent}`, [`What: ${card.what}`, `Why: ${card.why}`, `Device: ${card.device}`], [
      { title: 'Approve', data: { action: 'approve', token: t.approve }, style: 'positive' }, { title: 'Deny', data: { action: 'deny', token: t.deny }, style: 'destructive' },
      ...(t.kill_session ? [{ title: 'Kill session', data: { action: 'kill_session', token: t.kill_session }, style: 'destructive' }] : []),
    ]));
  }
  /** Bot Framework: the Authorization bearer is an RS256 JWT from api.botframework.com for this app id. */
  async verifyCallback(req: InboundRequest): Promise<CallbackResult | null> {
    const auth = req.headers.authorization ?? '';
    if (!/^Bearer /i.test(auth)) return null;
    if (!this.jwks || Date.now() - this.jwks.at > 3600_000) {
      try { this.jwks = { at: Date.now(), keys: await json(this.d.fetch, 'https://login.botframework.com/v1/.well-known/keys') }; } catch { return null; }
    }
    const claims = verifyJwtRS256(auth.slice(7), this.jwks.keys, { issuers: ['https://api.botframework.com'], audience: this.c.app_id, now: req.receivedAt });
    if (!claims) return null;
    try {
      const a = JSON.parse(req.rawBody.toString('utf8'));
      const v = a.value ?? {};
      const actor = String(a.from?.aadObjectId ?? '');
      if (!actor || typeof v.token !== 'string' || !['approve', 'deny', 'kill_session'].includes(v.action)) return null;
      return { action: v.action, target_id: '', external_actor_id: actor, token_id: sha(v.token), reason: null, external_ref: null };
    } catch { return null; }
  }
}

// ---------- Google Chat ----------
/** Messages with link buttons only: Chat's callback JWT audience is the Cloud project, which this config does not carry, so decisions are made in the console. */
class GoogleChat implements NotificationChannel {
  readonly type = 'google_chat' as const;
  private c: Cfg<'google_chat'>; private d: ChannelDeps; private token;
  constructor(c: Cfg<'google_chat'>, d: ChannelDeps) { this.c = c; this.d = d; this.token = googleToken(d.fetch, () => d.credentials(c.credential_ref), ['https://www.googleapis.com/auth/chat.bot']); }
  private url(p = '') { return `https://chat.googleapis.com/v1/${this.c.space.replace(/^\/+/, '')}/messages${p}`; }
  test() { return probe(async () => { await this.token.get(); return 'Google Chat token issued (the app must be added to the space)'; }); }
  async deliver(m: AlertMessage) {
    const r = await json(this.d.fetch, this.url(), { method: 'POST', headers: { authorization: `Bearer ${await this.token.get()}`, 'content-type': 'application/json' }, body: JSON.stringify({ cardsV2: [{ cardId: `a-${m.alert_id}`.slice(0, 80), card: { header: { title: headline(m) }, sections: [{ widgets: [{ textParagraph: { text: `<b>What happened:</b> ${m.what}<br><b>Why it matters:</b> ${m.why}<br><b>Next step:</b> ${m.next}` } }, { buttonList: { buttons: [{ text: 'Open in Cortextrace', onClick: { openLink: { url: m.console_url } } }] } }] }] } }] }) });
    return { external_ref: String(r.name ?? '') };
  }
}

// ---------- SMTP email (universal fallback) ----------
/** Minimal SMTP client: STARTTLS is mandatory (the connection is refused without it), optional AUTH PLAIN with `user:password`. */
class Email implements NotificationChannel {
  readonly type = 'email' as const;
  private c: Cfg<'email'>; private d: ChannelDeps;
  constructor(c: Cfg<'email'>, d: ChannelDeps) { this.c = c; this.d = d; }
  private async session<T>(fn: (cmd: (line: string | null, expect: number[]) => Promise<string>) => Promise<T>): Promise<T> {
    const limit = this.d.smtp_timeout_ms ?? 15_000;
    const sock: Socket = await new Promise((res, rej) => { const s = netConnect({ host: this.c.smtp_host, port: this.c.smtp_port }, () => res(s)); s.setTimeout(limit, () => s.destroy(new Error('SMTP timeout'))); s.once('error', rej); });
    let cur: Socket = sock; let buf = '';
    const waiters: ((s: string) => void)[] = [];
    const feed = (s: Socket) => s.on('data', (d) => { buf += d.toString('utf8'); const m = /(?:^|\r\n)(\d{3}) [^\r\n]*\r\n$/.exec(buf); if (m && waiters.length) { const out = buf; buf = ''; waiters.shift()!(out); } });
    // A reply is waited for with an end in every case: a socket that already closed (a 'close' event is not repeated, so a
    // listener added afterwards would wait forever), a close or error while waiting, and a server that stays silent.
    const read = () => new Promise<string>((res, rej) => {
      const s = cur;
      if (s.destroyed || s.closed) return rej(new ConnectorError('SMTP connection closed', true));
      const done = () => { clearTimeout(timer); s.off('error', onError); s.off('close', onClose); };
      const onError = (e: Error) => { done(); rej(e); };
      const onClose = () => { done(); rej(new ConnectorError('SMTP connection closed', true)); };
      const timer = setTimeout(() => { done(); rej(new ConnectorError('SMTP timeout', true)); }, limit);
      s.once('error', onError); s.once('close', onClose);
      waiters.push((out) => { done(); res(out); });
    });
    const cmd = async (line: string | null, expect: number[]) => {
      const p = read();
      if (line !== null) cur.write(`${line}\r\n`);
      const out = await p;
      const code = Number(out.slice(out.lastIndexOf('\n', out.length - 3) + 1, out.lastIndexOf('\n', out.length - 3) + 4));
      if (!expect.includes(code)) throw new ConnectorError(`SMTP ${this.c.smtp_host}: unexpected ${out.trim().slice(0, 120)}`, code >= 400 && code < 500);
      return out;
    };
    feed(cur);
    try {
      await cmd(null, [220]);
      const ehlo = await cmd('EHLO cortextrace', [250]);
      if (!/STARTTLS/i.test(ehlo)) throw new ConnectorError(`SMTP ${this.c.smtp_host} does not offer STARTTLS; refusing to send in clear text`, false);
      await cmd('STARTTLS', [220]);
      cur.removeAllListeners('data');
      cur = await new Promise<Socket>((res, rej) => { const t = tlsConnect({ socket: sock, servername: this.c.smtp_host, minVersion: 'TLSv1.2', rejectUnauthorized: true, ...this.d.tls }, () => res(t)); t.once('error', rej); });
      buf = ''; feed(cur);
      await cmd('EHLO cortextrace', [250]);
      if (this.c.credential_ref) {
        const [u, ...p] = (await this.d.credentials(this.c.credential_ref)).split(':');
        await cmd(`AUTH PLAIN ${Buffer.from(`\0${u}\0${p.join(':')}`).toString('base64')}`, [235]);
      }
      return await fn(cmd);
    } finally { cur.destroy(); sock.destroy(); }
  }
  test() { return probe(async () => this.session(async (cmd) => { await cmd('NOOP', [250]); await cmd('QUIT', [221]); return `SMTP ${this.c.smtp_host}:${this.c.smtp_port} reachable with STARTTLS`; })); }
  async deliver(m: AlertMessage) {
    const id = `<cortextrace-${sha(m.alert_id).slice(0, 16)}@cortextrace>`;
    const msg = [`From: ${this.c.from}`, `To: ${this.c.to.join(', ')}`, `Subject: =?UTF-8?B?${Buffer.from(headline(m)).toString('base64')}?=`, `Message-ID: ${id}`, `Date: ${new Date().toUTCString()}`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64', '', Buffer.from(bodyText(m)).toString('base64').replace(/(.{76})/g, '$1\r\n')].join('\r\n');
    await this.session(async (cmd) => {
      await cmd(`MAIL FROM:<${this.c.from}>`, [250]);
      for (const r of this.c.to) await cmd(`RCPT TO:<${r}>`, [250, 251]);
      await cmd('DATA', [354]);
      await cmd(`${msg.replace(/^\./gm, '..')}\r\n.`, [250]);
      await cmd('QUIT', [221]);
    });
    return { external_ref: id };
  }
}

export function createChannel(config: unknown, d: ChannelDeps): NotificationChannel {
  const c = channelConfigSchema.parse(config);
  switch (c.type) {
    case 'jira': return new Jira(c, d);
    case 'servicenow': return new ServiceNow(c, d);
    case 'pagerduty': return new PagerDuty(c, d);
    case 'opsgenie': return new Opsgenie(c, d);
    case 'slack': return new Slack(c, d);
    case 'teams': return new Teams(c, d);
    case 'google_chat': return new GoogleChat(c, d);
    case 'email': return new Email(c, d);
  }
}
export const isInteractive = (c: NotificationChannel): c is InteractiveChannel => typeof (c as InteractiveChannel).sendApproval === 'function';
export const tokenId = sha;
export type { TestResult };
