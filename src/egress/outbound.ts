import { createHmac, randomBytes } from 'node:crypto';
import { SECRET_PATTERNS } from '../core/redact.ts';
import { PII_DETECTORS, findPii } from '../core/pii.ts';
import { regexProblem } from '../gate/policy.ts';

/** Per detector: replace with a placeholder, refuse the whole request, or only record the hit (item 8). */
export type DetectorMode = 'redact' | 'block' | 'log_only';
/** custom detector names become part of the placeholder type (`custom_<name>`), so they are [a-z0-9_] */
export interface CustomDetector { name: string; regex: string; mode: DetectorMode }
export interface OutboundSettings { modes: Record<string, DetectorMode>; custom: CustomDetector[]; reversible: boolean }
export interface OutboundHit { type: string; placeholder: string; mode: DetectorMode }

interface Span { type: string; start: number; end: number; value: string }

const SECRET_TYPES = SECRET_PATTERNS.map((p) => p.label);
export const DETECTOR_IDS = [...SECRET_TYPES, ...PII_DETECTORS.map((d) => d.id)];

/**
 * One per agent session. Placeholders are `[REDACTED:type:xxxx]` where xxxx is an HMAC of the value under a random
 * per-session key: the same value maps to the same placeholder within the session (the model keeps context), and the
 * placeholder reveals nothing across sessions. In reversible mode the session keeps placeholder -> value in memory only,
 * so responses can be restored before they reach the agent.
 */
export class SessionRedactor {
  private key = randomBytes(32);
  private values = new Map<string, string>();
  /** exact values the broker delivered to this session (item 5 -> 8): matched literally, removed when the lease ends */
  private known = new Map<string, string>();
  private settings: () => OutboundSettings;

  constructor(settings: () => OutboundSettings) { this.settings = settings; }

  placeholder(type: string, value: string) {
    const ph = `[REDACTED:${type}:${createHmac('sha256', this.key).update(value).digest('hex').slice(0, 4)}]`;
    if (this.settings().reversible) this.values.set(ph, value);
    return ph;
  }

  /** Registers a broker-delivered value so it is caught even when it matches no format. Memory only. */
  addKnown(value: string, type = 'broker_secret') { if (value.length >= 8) this.known.set(value, type); }
  removeKnown(value: string) { this.known.delete(value); }

  private spans(text: string): Span[] {
    const s = this.settings();
    const out: Span[] = [];
    for (const [v, type] of this.known) for (let i = text.indexOf(v); i >= 0; i = text.indexOf(v, i + v.length)) out.push({ type, start: i, end: i + v.length, value: v });
    for (const p of SECRET_PATTERNS) {
      p.re.lastIndex = 0;
      for (const m of text.matchAll(p.re)) {
        // groups 1 and 2 are context kept visible (e.g. "Bearer ", "password="): only the value between them is replaced
        const pre = m[1] ?? '';
        const post = m[2] ?? '';
        const start = m.index! + pre.length;
        const end = m.index! + m[0].length - post.length;
        if (end > start) out.push({ type: p.label, start, end, value: text.slice(start, end) });
      }
    }
    for (const h of findPii(text)) out.push({ type: h.id, start: h.start, end: h.end, value: h.value });
    for (const c of s.custom) {
      if (regexProblem(c.regex)) continue;
      for (const m of text.matchAll(new RegExp(c.regex, 'g'))) if (m[0]) out.push({ type: `custom_${c.name}`, start: m.index!, end: m.index! + m[0].length, value: m[0] });
    }
    // earliest first, longer first at the same position; drop overlaps; skip our own placeholders
    out.sort((a, b) => a.start - b.start || b.end - a.end);
    const kept: Span[] = [];
    let end = -1;
    for (const sp of out) if (sp.start >= end && !sp.value.startsWith('[REDACTED:')) { kept.push(sp); end = sp.end; }
    return kept;
  }

  private modeOf(type: string): DetectorMode {
    const s = this.settings();
    if (type.startsWith('custom_')) return s.custom.find((c) => `custom_${c.name}` === type)?.mode ?? 'redact';
    return s.modes[type] ?? 'redact';
  }

  /** Redacts a complete text. `blocked` when any hit's detector is in block mode. */
  redact(text: string): { text: string; hits: OutboundHit[]; blocked: boolean } {
    const spans = this.spans(text);
    const hits: OutboundHit[] = [];
    let out = '';
    let pos = 0;
    let blocked = false;
    for (const sp of spans) {
      const mode = this.modeOf(sp.type);
      const ph = this.placeholder(sp.type, sp.value);
      hits.push({ type: sp.type, placeholder: ph, mode });
      if (mode === 'block') blocked = true;
      out += text.slice(pos, sp.start) + (mode === 'log_only' ? sp.value : ph);
      pos = sp.end;
    }
    return { text: out + text.slice(pos), hits, blocked };
  }

  /** Reversible mode: restores placeholders this session created (and only those). */
  rehydrate(text: string): string {
    if (!this.values.size) return text;
    return text.replace(/\[REDACTED:[a-z0-9_]+:[0-9a-f]{4}\]/g, (ph) => this.values.get(ph) ?? ph);
  }

  /** Streams: a value split across chunks is still caught (item 8 edge case). */
  stream(onHits: (h: OutboundHit[], blocked: boolean) => void): StreamRedactor { return new StreamRedactor(this, onHits); }
  rehydrateStream(): StreamRehydrator { return new StreamRehydrator(this); }

  /** Matches in `text` with offsets, for the stream redactor. */
  spansFor(text: string) { return this.spans(text); }
}

/** Longest value kept back between chunks so a split secret is seen whole; private keys may need more (see MAX_CARRY). */
const TAIL = 1024;
const MAX_CARRY = 64 * 1024;

export class StreamRedactor {
  private carry = '';
  private r: SessionRedactor;
  private onHits: (h: OutboundHit[], blocked: boolean) => void;
  constructor(r: SessionRedactor, onHits: (h: OutboundHit[], blocked: boolean) => void) { this.r = r; this.onHits = onHits; }

  /** Returns the redacted text that is safe to send now; the rest is held back until the next chunk or end(). */
  push(chunk: string): string {
    const buf = this.carry + chunk;
    let cut = Math.max(0, buf.length - TAIL);
    // never cut through a match: move the cut back to the start of any match that crosses it
    for (const sp of this.r.spansFor(buf)) if (sp.start < cut && sp.end > cut) cut = sp.start;
    if (buf.length - cut > MAX_CARRY) cut = buf.length - TAIL; // ponytail: a 64 KB+ unterminated match is flushed as is, redacted in pieces
    const head = buf.slice(0, cut);
    this.carry = buf.slice(cut);
    return this.emit(head);
  }

  end(): string {
    const rest = this.carry;
    this.carry = '';
    return this.emit(rest);
  }

  private emit(text: string) {
    if (!text) return '';
    const r = this.r.redact(text);
    if (r.hits.length) this.onHits(r.hits, r.blocked);
    return r.text;
  }
}

/** Restores placeholders in a streamed response, holding back a possibly split placeholder. */
export class StreamRehydrator {
  private carry = '';
  private r: SessionRedactor;
  constructor(r: SessionRedactor) { this.r = r; }
  push(chunk: string): string {
    const buf = this.carry + chunk;
    const open = buf.lastIndexOf('[REDACTED:');
    const partial = open >= 0 && !buf.includes(']', open) ? open : (() => {
      // a partial "[REDA" at the very end
      for (let i = Math.max(0, buf.length - 10); i < buf.length; i++) if ('[REDACTED:'.startsWith(buf.slice(i))) return i;
      return -1;
    })();
    const cut = partial >= 0 && buf.length - partial < 64 ? partial : buf.length;
    this.carry = buf.slice(cut);
    return this.r.rehydrate(buf.slice(0, cut));
  }
  end(): string { const c = this.carry; this.carry = ''; return this.r.rehydrate(c); }
}

/** `redaction_applied` payloads: one per detector, placeholder ids only (`aws_access_key:3f9a`), never the value. */
export function summarizeHits(hits: OutboundHit[]) {
  const by = new Map<string, { detector: string; mode: DetectorMode; count: number; ids: Set<string> }>();
  for (const h of hits) {
    const k = `${h.type}|${h.mode}`;
    const g = by.get(k) ?? { detector: h.type, mode: h.mode, count: 0, ids: new Set<string>() };
    g.count++;
    g.ids.add(h.placeholder.slice(10, -1));
    by.set(k, g);
  }
  return [...by.values()].map((g) => ({ detector: g.detector, mode: g.mode, count: g.count, placeholder_ids: [...g.ids].slice(0, 200) }));
}
