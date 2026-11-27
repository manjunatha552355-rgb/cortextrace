/**
 * Item 43: browser-automation and computer-use action detection.
 *
 * Sources: process command lines (CDP remote debugging, WebDriver, Playwright, Puppeteer, OS input synthesis), loopback
 * connections to DevTools ports, MCP browser tools (Playwright MCP, Puppeteer MCP), computer-use tool calls (Anthropic
 * `computer`, OpenAI `computer_use`), and the CorteXtrace browser extension via native messaging (extension/).
 * Every finding becomes a `browser_action` event; actions on sensitive domains are gated as kind `browser_action`.
 */
import type { AgentEvent } from '../core/schema.ts';

export type Automation = 'cdp' | 'webdriver' | 'playwright' | 'puppeteer' | 'accessibility' | 'extension' | 'computer_use' | 'unknown';
export type BrowserActionKind = 'navigate' | 'submit_form' | 'download' | 'upload' | 'oauth_consent' | 'click' | 'type';
export interface BrowserAction { url_host: string; action: BrowserActionKind; automated: boolean; automation: Automation; sensitive_domain: boolean; field_types: string[] }

/** Command-line signatures, the same on Windows, macOS and Linux (only the executable names differ). */
const PROCESS_SIGNS: [RegExp, Automation][] = [
  [/--remote-debugging-(?:port|pipe)\b/i, 'cdp'],
  [/\b(?:chromedriver|msedgedriver|geckodriver|safaridriver)(?:\.exe)?\b/i, 'webdriver'],
  [/ms-playwright|playwright[\\/](?:driver|lib)|\bnpx\s+playwright\b|@playwright[\\/]|playwright-core/i, 'playwright'],
  [/puppeteer|\.cache[\\/]puppeteer/i, 'puppeteer'],
  [/\b(?:xdotool|ydotool|cliclick|nircmd|autohotkey(?:64)?)\b|pyautogui|pynput|UIAutomationClient|osascript.*System Events.*(?:keystroke|click)|AT-SPI|XTest/i, 'accessibility'],
];
const DEVTOOLS_PORTS = new Set([9222, 9229, 9223, 9333]);

/** Detects automation in a process start, a DevTools connection or a command. Null when nothing matched. */
export function automationOf(e: AgentEvent): Automation | null {
  const p = e.payload as Record<string, any>;
  if (e.event_type === 'network_connection_metadata') {
    const port = Number(p.remote_port ?? 0);
    const loop = p.loopback === true || /^(127\.|::1|localhost)/.test(String(p.remote_ip ?? p.host ?? ''));
    if (loop && DEVTOOLS_PORTS.has(port)) return 'cdp';
    if (typeof p.url === 'string' && /\/devtools\/(browser|page)\//.test(p.url)) return 'cdp';
    return null;
  }
  if (e.event_type === 'process_started' || e.event_type === 'command_execution') {
    const text = `${p.executable ?? ''} ${p.command ?? ''}`;
    for (const [re, a] of PROCESS_SIGNS) if (re.test(text)) return a;
  }
  return null;
}

const MCP_BROWSER = /^(?:mcp__)?(?:playwright|puppeteer|browser|browsermcp|chrome-devtools)(?:__|\/|[_.-])/i;
const TOOL_ACTION: [RegExp, BrowserActionKind][] = [
  [/navigate|goto|open_url|new_page/i, 'navigate'],
  [/fill_form|submit|press_key.*enter/i, 'submit_form'],
  [/file_upload|upload/i, 'upload'],
  [/download/i, 'download'],
  [/type|fill|press/i, 'type'],
  [/click|hover|select|drag/i, 'click'],
];

/**
 * A tool or MCP call that drives a browser or the desktop, mapped to a browser action. Computer-use calls (`computer`
 * with an `action` argument) count as desktop automation.
 */
export function browserActionOfTool(e: AgentEvent, sensitive: string[]): BrowserAction | null {
  if (e.event_type !== 'tool_call' && e.event_type !== 'mcp_call') return null;
  const p = e.payload as Record<string, any>;
  const tool = String(p.mcp_server && p.mcp_tool ? `${p.mcp_server}__${p.mcp_tool}` : p.tool_name ?? '');
  const args = (typeof p.arguments === 'object' && p.arguments) || (typeof p.tool_input === 'object' && p.tool_input) || {};
  const computer = /^(?:computer|computer_use(?:_preview)?)$/i.test(String(p.tool_name ?? '')) || (typeof args.action === 'string' && /^(left_click|right_click|double_click|type|key|mouse_move|screenshot|scroll)$/.test(args.action));
  if (!computer && !MCP_BROWSER.test(tool)) return null;
  const automation: Automation = computer ? 'computer_use' : /puppeteer/i.test(tool) ? 'puppeteer' : /playwright/i.test(tool) ? 'playwright' : /chrome-devtools/i.test(tool) ? 'cdp' : 'unknown';
  const verb = computer ? String(args.action ?? '') : tool;
  const action = TOOL_ACTION.find(([re]) => re.test(verb))?.[1] ?? 'click';
  const url = String(args.url ?? args.href ?? '');
  const host = url ? hostOf(url) : '';
  const fields = Array.isArray(args.fields) ? args.fields.map((f: any) => String(f?.type ?? '').toLowerCase()).filter(Boolean).slice(0, 64) : [];
  return { url_host: host, action, automated: true, automation, sensitive_domain: !!host && isSensitive(host, sensitive), field_types: fields };
}

export function hostOf(url: string) { try { return new URL(url).hostname.toLowerCase(); } catch { return ''; } }

export function isSensitive(host: string, list: string[]) {
  const h = host.toLowerCase();
  return list.some((d) => { const p = d.toLowerCase().replace(/^\*\./, ''); return h === p || h.endsWith(`.${p}`); });
}

const CREDENTIAL_FIELDS = /^(password|current-password|new-password|one-time-code|cc-number|cc-csc|cc-exp|card|cvc|iban|otp)$/;

/**
 * Gate findings for a browser action (item 43 behaviour 3). Automation on a sensitive domain is held in every mode when
 * browser.block_automation_on_sensitive is on (it works like an enforce-mode policy); elsewhere payment or credential
 * submissions, uploads, downloads and OAuth consent are HIGH so ask_on_risky and enforce hold them.
 */
export function browserFindings(a: BrowserAction, blockOnSensitive: boolean): { severity: 'MEDIUM' | 'HIGH' | 'CRITICAL'; reason: string; hold: boolean }[] {
  if (!a.automated) return [];
  const out: { severity: 'MEDIUM' | 'HIGH' | 'CRITICAL'; reason: string; hold: boolean }[] = [];
  const creds = a.field_types.some((f) => CREDENTIAL_FIELDS.test(f));
  if (a.sensitive_domain && blockOnSensitive) out.push({ severity: 'HIGH', hold: true, reason: `automated ${a.action} on sensitive site ${a.url_host}` });
  if (a.action === 'submit_form' && creds) out.push({ severity: 'HIGH', hold: a.sensitive_domain && blockOnSensitive, reason: `automated form submission with ${a.field_types.filter((f) => CREDENTIAL_FIELDS.test(f)).join(', ')} fields` });
  if (a.action === 'oauth_consent') out.push({ severity: 'HIGH', hold: false, reason: 'automated OAuth consent' });
  if (a.action === 'upload' || a.action === 'download') out.push({ severity: 'MEDIUM', hold: false, reason: `automated file ${a.action}` });
  return out;
}

/** Native messaging framing (Chrome, Edge, Firefox): 4-byte little-endian length, then UTF-8 JSON. */
export function encodeNative(msg: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(msg), 'utf8');
  const head = Buffer.alloc(4);
  head.writeUInt32LE(body.length, 0);
  return Buffer.concat([head, body]);
}

export function decodeNative(buf: Buffer): { messages: unknown[]; rest: Buffer } {
  const messages: unknown[] = [];
  let off = 0;
  while (buf.length - off >= 4) {
    const len = buf.readUInt32LE(off);
    if (len > 1024 * 1024) throw new Error('native message too large');
    if (buf.length - off - 4 < len) break;
    messages.push(JSON.parse(buf.subarray(off + 4, off + 4 + len).toString('utf8')));
    off += 4 + len;
  }
  return { messages, rest: buf.subarray(off) };
}
