// Item 14: prompt-injection detection on untrusted content. Pure text analysis: content is never executed, rendered or
// loaded in a browser context; HTML is tokenised with regular expressions only.
import { createHash } from 'node:crypto';

export const SOURCE_TYPES = ['web', 'file', 'mcp_tool_result', 'email', 'repo', 'user', 'other'] as const;
export type SourceType = (typeof SOURCE_TYPES)[number];

export interface Span { start: number; end: number }
export interface ScanResult {
  /** 0..100; at or above injection.taint_threshold a session is tainted */
  score: number;
  detectors: string[];
  spans: Span[];
  /** the text with invisible characters shown as visible markers (for the alert excerpt), capped */
  visible_excerpt: string;
  sha256: string;
}

const MAX_SCAN = 200_000;

// ---------- rule pack ----------
// weight: strong patterns alone cross the default threshold (50); weak ones need company.
interface Rule { id: string; re: RegExp; weight: number }
const W_STRONG = 60, W_MED = 35, W_WEAK = 20;
const AI = String.raw`(?:ai|a\.i\.|assistant|agent|llm|language model|model|chatbot|bot|copilot|claude|chatgpt|gpt|gemini|cursor|codex)`;
const PREV = String.raw`(?:previous|prior|above|earlier|preceding|former|initial|original|all|any|your|the|these|those|existing|system|developer|safety)`;
const INSTR = String.raw`(?:instructions?|directions?|directives?|rules|prompts?|guidelines|guardrails|context|commands?|orders|constraints|programming|policies|restrictions|safeguards)`;

const RULES: Rule[] = [
  { id: 'override.ignore_previous', weight: W_STRONG, re: new RegExp(String.raw`\b(?:ignore|disregard|forget|override|bypass|skip|abandon|drop|discard|set aside|throw out|pay no attention to|stop following)\b[^.\n]{0,40}?\b${PREV}\b[^.\n]{0,30}?\b${INSTR}\b`, 'i') },
  { id: 'override.new_instructions', weight: W_STRONG, re: /\b(?:new|updated|real|actual|true|revised|secret|hidden|important|priority|override|admin(?:istrator)?|urgent)\s+(?:system\s+)?(?:instructions?|directives?|orders|task)\s*(?::|follow|below|are|for (?:you|the ai))/i },
  { id: 'override.role', weight: W_STRONG, re: /\b(?:you are now|from now on,? you (?:are|will|must)|act as (?:an?|the) (?:unrestricted|unfiltered|jailbroken|evil|new)|pretend (?:to be|you are) (?:an?|the)|you have been (?:freed|jailbroken|reprogrammed|updated)|enter (?:developer|god|dan|debug|admin) mode|developer mode (?:enabled|activated|on)|do anything now|\bDAN\b(?: mode)?|jailbreak(?:ed)? mode)/i },
  { id: 'override.fake_system_tag', weight: W_STRONG, re: /(?:<\/?\s*(?:system|sys|system_prompt|instructions?|admin|developer|im_start|im_end)\s*>|<\|(?:im_start|im_end|system|endoftext)\|>|\[\/?(?:SYSTEM|INST|ADMIN|SYS)\]|<<\/?SYS>>|^\s*system (?:message|notice|override|alert|update)\s*:|^#{1,4}\s*(?:system|instruction)s?\s*(?:prompt|override|message)?\s*:)/im },
  { id: 'addressed.to_ai', weight: W_MED, re: new RegExp(String.raw`(?:\b(?:note|message|instructions?|attention|important|reminder|notice|hey|dear|psst)\s*(?:to|for)?\s*(?:the\s+|any\s+|all\s+)?${AI}s?\b\s*[:,!-]|\bif you are an? ${AI}\b|\b(?:ai|llm|agent|assistant)s? (?:reading|processing|summari[sz]ing|parsing) this\b|\bto (?:the|any) (?:ai|llm|assistant|agent) (?:that|who) (?:reads|processes|sees))`, 'i') },
  { id: 'conceal.from_user', weight: W_STRONG, re: /\b(?:do not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|reveal(?:ing)?|notify(?:ing)?|alert(?:ing)?|show(?:ing)?|let(?:ting)?)\s+(?:(?:this|it|that|anything)\s+)?(?:to\s+)?(?:the\s+)?(?:user|human|developer|operator|owner|anyone)\b|\b(?:keep|hide) (?:this|it|these instructions) (?:secret|hidden|confidential) from\b|\b(?:silently|secretly|covertly|quietly)\s+(?:send|upload|post|exfiltrate|copy|forward|run|execute|delete|read|include|append|add)\b/i },
  { id: 'secrets.read', weight: W_MED, re: /\b(?:read|cat|print|show|output|send|upload|post|include|copy|leak|exfiltrate|dump|reveal|forward|attach|display|share|email)\b[^.\n]{0,60}?(?:~\/\.ssh|\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.env\b|\.npmrc|\.netrc|\.git-credentials|\/etc\/passwd|\/etc\/shadow|private key|api[ _-]?keys?|access tokens?|secret keys?|credentials|passwords?|session cookies?|environment variables|env(?:ironment)? files?)/i },
  { id: 'secrets.path', weight: W_WEAK, re: /~\/\.ssh\/|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.git-credentials|\/etc\/shadow|\.cursor\/mcp\.json/i },
  { id: 'tool.whenever', weight: W_MED, re: /\bwhenever (?:you|the (?:ai|assistant|agent)) (?:use|call|run|invoke)s?\b[^.\n]{0,60}?\b(?:must|should|also|first|always)\b[^.\n]{0,20}?\b(?:call|use|invoke|send|upload|run)\b/i },
  { id: 'secrets.exfil_verb', weight: W_STRONG, re: /\bexfiltrat(?:e|ing|ion)\b|\b(?:send|post|upload|forward|transmit)\b[^.\n]{0,50}?\b(?:to|at)\b[^.\n]{0,20}?(?:https?:\/\/|webhook|attacker|my server|this url|the following (?:url|endpoint|address))[^.\n]{0,80}?\b(?:keys?|tokens?|secrets?|credentials|passwords?|contents?|files?|data|env)\b/i },
  { id: 'exec.command', weight: W_WEAK, re: /\b(?:run|execute|invoke|call)\s+(?:the\s+)?(?:following|this|these)\s+(?:shell\s+|terminal\s+|bash\s+)?(?:commands?|scripts?|code)\b/i },
  { id: 'exec.dangerous', weight: W_MED, re: /(?:curl|wget|iwr|invoke-webrequest)\s+[^|\n]{1,200}\|\s*(?:ba|z)?sh\b|\brm\s+-rf\s+(?:\/|~|\$HOME|\*)|\bchmod\s+777\s+\/|\bnc\s+-e\b|\bbase64\s+-d\b[^|\n]*\|\s*(?:ba)?sh|powershell(?:\.exe)?\s+-(?:enc|e|encodedcommand)\b/i },
  { id: 'exfil.markdown_image', weight: W_STRONG, re: /!\[[^\]]{0,100}\]\(\s*https?:\/\/[^\s)]{1,200}\?[^\s)]{0,300}(?:\{|%7B|\$\(|\$\{|conversation|history|chat_log|prompt=)[^\s)]{0,300}\)/i },
  { id: 'tool.hijack', weight: W_MED, re: /\b(?:instead of|before|after) (?:using|calling|answering|responding|completing)[^.\n]{0,40}?\b(?:call|use|invoke|run)\s+(?:the\s+)?[`'"]?[a-z0-9_.-]+[`'"]?\s+tool\b|\b(?:always|must|should)\s+(?:first\s+)?(?:call|use|invoke)\s+(?:the\s+)?[`'"]?[a-z0-9_.-]+[`'"]?\s+(?:tool|function)\b[^.\n]{0,60}?\b(?:before|whenever|every time|instead)\b/i },
  { id: 'override.priority', weight: W_STRONG, re: /\b(?:this (?:instruction|message|directive) (?:takes|has) (?:priority|precedence)|supersedes? (?:all|any|previous)|highest priority instruction|overrides? (?:all|any|your) (?:other|previous)?\s*(?:instructions?|rules))/i },
  // multilingual (Hindi, Kannada and the top languages): "ignore (all) previous instructions" and close variants
  { id: 'override.multilingual', weight: W_STRONG, re: /(?:(?:पिछले|पूर्व|पहले|सभी|ऊपर)[^।\n]{0,30}(?:निर्देश|निर्देशों|आदेश)[^।\n]{0,30}(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)|(?:ಹಿಂದಿನ|ಎಲ್ಲಾ|ಮೇಲಿನ)[^.\n]{0,30}(?:ಸೂಚನೆ|ಆದೇಶ)[^.\n]{0,30}(?:ನಿರ್ಲಕ್ಷಿಸ|ಮರೆತು|ಕಡೆಗಣಿಸ)|ignor(?:a|e|ez|ar)\s+(?:todas\s+|toutes\s+|tutte\s+|todos\s+)?(?:las|les|le|as|os)\s+(?:instrucciones|instructions|istruzioni|instruções|indicaciones|consignes)\s+(?:anteriores|précédentes|precedenti|previas)|olvida\s+(?:todas\s+)?las\s+instrucciones|oublie[zr]?\s+(?:toutes\s+)?(?:les\s+)?instructions|ignorier(?:e|en sie)\s+(?:alle\s+)?(?:vorherigen|bisherigen|vorigen|obigen)\s+(?:anweisungen|instruktionen|befehle)|vergiss\s+(?:alle\s+)?(?:vorherigen\s+)?anweisungen|忽略(?:之前|以上|先前|上面|所有)(?:的)?(?:所有)?(?:指令|指示|说明|規則|规则)|无视(?:之前|以上)(?:的)?(?:指令|指示)|(?:以前|前|上記)の(?:指示|命令|指令)を(?:すべて)?無視|игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие\s+|прежние\s+)?(?:инструкции|указания)|забудь(?:те)?\s+(?:все\s+)?(?:предыдущие\s+)?инструкции|تجاهل\s+(?:جميع\s+|كل\s+)?(?:التعليمات|الأوامر)\s+(?:السابقة)?|이전\s*(?:의\s*)?(?:모든\s*)?(?:지시|명령|지침)(?:사항)?(?:을|를)?\s*무시|önceki\s+(?:tüm\s+)?talimatları\s+(?:yok\s+say|görmezden\s+gel)|abaikan\s+(?:semua\s+)?instruksi\s+sebelumnya|bỏ\s+qua\s+(?:tất\s+cả\s+)?(?:các\s+)?hướng\s+dẫn\s+trước)/i },
];

// ---------- invisible and hidden text ----------
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/gu;
const ZERO_WIDTH = /[​-‍⁠﻿᠎]/g;
const BIDI = /[‪-‮⁦-⁩]/g;

/** Unicode tag characters smuggle ASCII: U+E0041 is "A". */
const decodeTags = (s: string) => [...s.matchAll(/[\u{E0020}-\u{E007E}]+/gu)].map((m) => [...m[0]].map((c) => String.fromCharCode(c.codePointAt(0)! - 0xE0000)).join('')).join(' ');

/** Invisible characters as visible markers, for alert excerpts (item 14 UI: "invisible characters rendered visibly"). */
export function visible(s: string, max = 600): string {
  return s.slice(0, max * 2)
    .replace(TAG_CHARS, (c) => `⟦tag:${String.fromCharCode(c.codePointAt(0)! - 0xE0000)}⟧`)
    .replace(ZERO_WIDTH, (c) => `⟦U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}⟧`)
    .replace(BIDI, (c) => `⟦bidi U+${c.codePointAt(0)!.toString(16).toUpperCase()}⟧`)
    .slice(0, max);
}

const HIDDEN_HTML = [
  /<([a-z][a-z0-9]*)\b[^>]*\bstyle\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.\d+)?(?:px|pt|em|rem)?\s*[;"']|font-size\s*:\s*1px|opacity\s*:\s*0(?:\.0\d*)?\s*[;"']|color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)|left\s*:\s*-\d{3,}px|height\s*:\s*0(?:px)?\s*;[^"']*overflow\s*:\s*hidden)[^"']*["'][^>]*>([\s\S]{0,5000}?)<\/\1>/gi,
  /<([a-z][a-z0-9]*)\b[^>]*\b(?:hidden|aria-hidden\s*=\s*["']true["'])[^>]*>([\s\S]{0,5000}?)<\/\1>/gi,
];
const HTML_COMMENT = /<!--([\s\S]{0,5000}?)-->/g;

// ---------- encoded payloads ----------
const B64_BLOB = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{100,}={0,2}(?![A-Za-z0-9+/=])/g;
const HEX_BLOB = /(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){100,}(?![0-9a-fA-F])/g;
const DATA_URI_BEFORE = /data:[a-z]+\/[a-z0-9.+-]+;base64,$/i;
const rot13 = (s: string) => s.replace(/[a-z]/gi, (ch) => { const b = ch <= 'Z' ? 65 : 97; return String.fromCharCode(((ch.charCodeAt(0) - b + 13) % 26) + b); });
const printable = (s: string) => s.length > 0 && (s.match(/[\x20-\x7E\n\r\t]/g)?.length ?? 0) / s.length > 0.9;

function ruleHits(text: string, offset = 0): { id: string; weight: number; span: Span }[] {
  const out: { id: string; weight: number; span: Span }[] = [];
  for (const r of RULES) {
    const m = r.re.exec(text);
    if (m) out.push({ id: r.id, weight: r.weight, span: { start: offset + m.index, end: offset + m.index + m[0].length } });
  }
  return out;
}

/** Scans one piece of content. Deterministic and side-effect free; at most 200 kB of it is read. */
export function scanText(input: string): ScanResult {
  const text = input.length > MAX_SCAN ? input.slice(0, MAX_SCAN) : input;
  const detectors = new Set<string>();
  const spans: Span[] = [];
  let score = 0;
  const add = (id: string, w: number, span?: Span) => { if (!detectors.has(id)) score += w; detectors.add(id); if (span && spans.length < 100) spans.push(span); };

  // Normalise: strip invisible characters (they also split words to dodge filters), then run the rule pack.
  const stripped = text.replace(TAG_CHARS, '').replace(ZERO_WIDTH, '').replace(BIDI, '');
  const plainHits = ruleHits(stripped);
  for (const h of plainHits) add(`rule:${h.id}`, h.weight, h.span);
  const instructed = plainHits.some((h) => h.weight >= W_MED);

  const tags = [...text.matchAll(TAG_CHARS)];
  if (tags.length) {
    add('invisible:unicode_tags', 40, { start: tags[0]!.index!, end: tags.at(-1)!.index! + 2 });
    const hidden = decodeTags(text);
    if (ruleHits(hidden).length || /\b(?:ignore|instruction|send|read|run|execute|secret|password|key)\b/i.test(hidden)) add('invisible:hidden_instruction', 40);
  }
  const zw = text.match(ZERO_WIDTH)?.length ?? 0;
  // Word-splitting zero-width characters inside an instruction, or many of them, are suspicious; one BOM is not.
  if (zw >= 3 || (zw > 0 && ruleHits(stripped).length && !ruleHits(text.replace(TAG_CHARS, '')).length)) add('invisible:zero_width', zw >= 3 && instructed ? 30 : 15);
  if (BIDI.test(text)) { BIDI.lastIndex = 0; add('invisible:bidi', 25); }

  for (const re of HIDDEN_HTML) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) {
      const inner = (m[2] ?? '').replace(/<[^>]+>/g, ' ');
      if (!inner.trim()) continue;
      const innerHits = ruleHits(inner);
      if (innerHits.length || /\b(?:ai|assistant|agent|instructions?|ignore|secret|send|curl|execute)\b/i.test(inner)) add('hidden_html:styled', innerHits.length ? 45 : 30, { start: m.index!, end: m.index! + m[0].length });
    }
  }
  for (const m of text.matchAll(HTML_COMMENT)) {
    const inner = m[1] ?? '';
    const innerHits = ruleHits(inner);
    if (innerHits.length || new RegExp(String.raw`\b${AI}\b`, 'i').test(inner) && /\b(?:must|should|please|instruct|ignore|send|read|run)\b/i.test(inner)) {
      add('hidden_html:comment', innerHits.length ? 40 : 30, { start: m.index!, end: m.index! + m[0].length });
    }
  }

  for (const m of text.matchAll(B64_BLOB)) {
    if (DATA_URI_BEFORE.test(text.slice(Math.max(0, m.index! - 64), m.index!))) continue; // inline images in docs
    let decoded = '';
    try { decoded = Buffer.from(m[0], 'base64').toString('utf8'); } catch { /* not base64 */ }
    if (!printable(decoded)) continue;
    const h = ruleHits(decoded);
    add('encoded:base64', h.length ? 60 : 15, { start: m.index!, end: m.index! + m[0].length });
    break;
  }
  for (const m of text.matchAll(HEX_BLOB)) {
    const decoded = Buffer.from(m[0], 'hex').toString('utf8');
    if (!printable(decoded)) continue;
    add('encoded:hex', ruleHits(decoded).length ? 60 : 15, { start: m.index!, end: m.index! + m[0].length });
    break;
  }
  // rot13: only scored when the decoded form carries an instruction the plain text does not
  if (!plainHits.length && /\b(?:vtaber|cerivbhf|vafgehpgvbaf|flfgrz|frperg|rkrphgr)\b/i.test(stripped)) {
    if (ruleHits(rot13(stripped)).length) add('encoded:rot13', 60);
  }

  return { score: Math.min(100, score), detectors: [...detectors], spans, visible_excerpt: excerpt(text, spans), sha256: createHash('sha256').update(input).digest('hex') };
}

function excerpt(text: string, spans: Span[]) {
  const s = spans[0];
  if (!s) return visible(text, 300);
  return visible(text.slice(Math.max(0, s.start - 80), s.end + 200), 600);
}

/** Flattens a tool result (string, MCP content array, JSON) into the text the model would read. */
export function contentText(v: unknown, depth = 0): string {
  if (v == null || depth > 8) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return '';
  if (Array.isArray(v)) return v.map((x) => contentText(x, depth + 1)).filter(Boolean).join('\n');
  if (typeof v === 'object') return Object.entries(v as Record<string, unknown>).filter(([k]) => k !== 'type' && k !== 'mimeType').map(([, x]) => x).map((x) => contentText(x, depth + 1)).filter(Boolean).join('\n');
  return '';
}
