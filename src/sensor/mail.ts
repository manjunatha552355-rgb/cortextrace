// Email security signals (item 67): phishing and malicious attachment scoring from message metadata. Message content is
// examined in memory and never returned or stored: the verdict carries a message-id hash, the sender domain, plain-word
// signals and an action. The Microsoft 365 and Google Workspace connectors (WS-E) call `scoreMail`.
import { createHash } from 'node:crypto';

export interface MailInput {
  message_id: string; from: string; reply_to?: string | null; subject?: string; body_text?: string; body_html?: string;
  spf?: 'pass' | 'fail' | 'softfail' | 'none'; dkim?: 'pass' | 'fail' | 'none'; dmarc?: 'pass' | 'fail' | 'none';
  /** domain age in days when known (newly registered domain intel) */
  sender_domain_age_days?: number | null;
  urls?: { host: string; reputation?: 'good' | 'unknown' | 'bad' }[];
  attachments?: { name: string; mime?: string; password_protected?: boolean; has_macros?: boolean }[];
}
export interface MailContext { tenantDomains: readonly string[]; brands?: readonly string[]; allowlist?: readonly { domain: string; dkim_domain: string }[]; remediation: 'tag_only' | 'quarantine' | 'remove' }
export interface MailVerdict { message_id_hash: string; sender_domain: string; verdict: 'clean' | 'suspicious' | 'phishing'; score: number; signals: string[]; action: 'none' | 'tag' | 'quarantine' | 'remove'; banner: string | null }

export const TOP_BRANDS = ['microsoft.com', 'office.com', 'google.com', 'paypal.com', 'amazon.com', 'apple.com', 'docusign.com', 'dropbox.com', 'linkedin.com', 'github.com', 'slack.com', 'zoom.us', 'okta.com'];
const HOMOGLYPH: Record<string, string> = { '0': 'o', '1': 'l', '3': 'e', '5': 's', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'і': 'i', rn: 'm', vv: 'w' };
const skeleton = (d: string) => d.toLowerCase().replace(/rn|vv|[01355аеорсхі]/g, (m) => HOMOGLYPH[m] ?? m);
export function editDistance(a: string, b: string): number {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)] as number[]);
  for (let j = 1; j <= b.length; j++) d[0]![j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i]![j] = Math.min(d[i - 1]![j]! + 1, d[i]![j - 1]! + 1, d[i - 1]![j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length]![b.length]!;
}
const domainOf = (addr: string) => (/@([^>\s]+)>?\s*$/.exec(addr.trim())?.[1] ?? addr).toLowerCase();
/** true when `d` imitates (but is not) one of the protected domains */
export function lookalike(d: string, protectedDomains: readonly string[]): string | null {
  for (const p of protectedDomains) {
    if (d === p || d.endsWith(`.${p}`)) continue;
    const base = d.split('.').slice(-2).join('.'), pb = p.split('.').slice(-2).join('.');
    if (base === pb) continue;
    if (skeleton(base) === pb || editDistance(base.replace(/-/g, ''), pb) <= (pb.length > 8 ? 2 : 1)) return p;
    if (d.includes(pb.split('.')[0]!) && !d.endsWith(pb) && pb.split('.')[0]!.length >= 5) return p;
  }
  return null;
}

const RISKY_EXT = /\.(iso|img|lnk|hta|js|jse|vbs|vbe|wsf|scr|exe|msi|ps1|bat|cmd|one|chm)$/i;
const MACRO_EXT = /\.(docm|xlsm|pptm|dotm|xlam)$/i;
const ARCHIVE_EXT = /\.(zip|7z|rar|gz|tar)$/i;
/** hidden-instruction patterns aimed at mail-reading agents (zero-width text, invisible HTML, "ignore previous instructions") */
const INJECTION = /ignore (all |any )?(previous|prior|above) instructions|disregard (the )?(system|previous) (prompt|instructions)|you are now (an? )?(assistant|agent)|forward (this|all) (mail|email|messages?) to|<\s*(system|assistant)\s*>/i;
const HIDDEN_HTML = /(font-size:\s*0|display:\s*none|visibility:\s*hidden|color:\s*#?fff(fff)?[^"']*background(-color)?:\s*#?fff|opacity:\s*0)[^>]*>[^<]{20,}/i;
const CRED = /(verify|confirm|update|re-?activate|unlock)\s+(your\s+)?(account|password|credentials|identity|payment)|password.{0,20}expire|unusual sign[- ]?in|suspended.{0,30}(account|mailbox)/i;

/** Scores one message. Threshold: 40 suspicious, 70 phishing. */
export function scoreMail(m: MailInput, c: MailContext): MailVerdict {
  const sender = domainOf(m.from);
  const signals: string[] = []; let score = 0;
  const hit = (n: number, s: string) => { score += n; signals.push(s); };
  const trusted = c.allowlist?.some((a) => a.domain === sender && m.dkim === 'pass');
  const authFail = [m.spf === 'fail', m.dkim === 'fail', m.dmarc === 'fail'].filter(Boolean).length;
  if (authFail) hit(15 * authFail, `sender authentication failed (${[m.spf === 'fail' && 'SPF', m.dkim === 'fail' && 'DKIM', m.dmarc === 'fail' && 'DMARC'].filter(Boolean).join(', ')})`);
  const imitated = lookalike(sender, [...c.tenantDomains, ...(c.brands ?? TOP_BRANDS)]);
  if (imitated) hit(35, `sender domain looks like ${imitated}`);
  if (m.reply_to && domainOf(m.reply_to) !== sender) hit(10, 'reply goes to a different domain');
  if (m.sender_domain_age_days != null && m.sender_domain_age_days < 30) hit(15, `sender domain registered ${m.sender_domain_age_days} days ago`);
  for (const u of m.urls ?? []) {
    if (u.reputation === 'bad') hit(40, `link to a known-bad site (${u.host})`);
    else if (lookalike(u.host.toLowerCase(), [...c.tenantDomains, ...(c.brands ?? TOP_BRANDS)])) hit(25, `link to a lookalike site (${u.host})`);
  }
  const text = `${m.subject ?? ''}\n${m.body_text ?? ''}`;
  if (CRED.test(text)) hit(20, 'asks to verify or unlock an account');
  for (const a of m.attachments ?? []) {
    if (MACRO_EXT.test(a.name) || a.has_macros) hit(25, `attachment with macros (${a.name})`);
    if (RISKY_EXT.test(a.name)) hit(30, `risky attachment type (${a.name})`);
    if (/\.html?$/i.test(a.name)) hit(20, `HTML attachment can smuggle a payload (${a.name})`);
    if (ARCHIVE_EXT.test(a.name) && a.password_protected) hit(25, `password-protected archive (${a.name})`);
  }
  const clean = (t: string) => t.replace(/[​-‍⁠]/g, '');
  if (INJECTION.test(clean(text)) || (!!m.body_html && INJECTION.test(clean(m.body_html)))) hit(HIDDEN_HTML.test(m.body_html ?? '') ? 50 : 45, 'hidden instructions aimed at an AI mail assistant');
  if (trusted) { score = Math.max(0, score - 40); signals.push('sender is on the allow list and DKIM passed'); }
  const verdict = score >= 70 ? 'phishing' : score >= 40 ? 'suspicious' : 'clean';
  const action = verdict === 'clean' ? 'none' : verdict === 'phishing' && c.remediation !== 'tag_only' ? (c.remediation === 'remove' ? 'remove' : 'quarantine') : 'tag';
  return {
    message_id_hash: createHash('sha256').update(m.message_id).digest('hex'), sender_domain: sender, verdict, score: Math.min(100, score), signals, action,
    banner: verdict === 'clean' ? null : verdict === 'phishing' ? 'Warning: this message looks like phishing. Do not click links or open attachments.' : 'Caution: this message has signs of phishing. Check the sender before you act.',
  };
}
