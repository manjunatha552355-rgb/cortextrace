// Item 48: file and DLP label integration. Reads Microsoft Purview (MIP) sensitivity labels from file metadata only
// (Office files: docProps/custom.xml; PDF: MSIP_Label properties in the Info dictionary or XMP; any file: a sidecar),
// maps them to Cortextrace classifications per tenant, and feeds the gate: data from a restricted file may only go to the
// approved internal LLM endpoints. Label reading never decrypts or reads file content; an encrypted file records the access.
import { closeSync, existsSync, fstatSync, openSync, readSync, statSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';
import type { DatabaseSync } from 'node:sqlite';
import { checkChange, type ChangeContext, type Config } from '../core/config.ts';
import { DATA_CLASSES, type AgentEvent, type DataClass } from '../core/schema.ts';
import type { AuditInput } from '../core/schema/audit.ts';
import type { DetectorExtension } from '../detection/detector.ts';
import { ConnectorError, json, type CredentialResolver, type Fetch } from './net.ts';
import type { GateHit } from './accounts.ts';

const RANK: Record<DataClass, number> = { public: 0, internal: 1, confidential: 2, restricted: 3 };
const MAX_FILE = 200 * 1024 * 1024;
export interface FileLabel { source: 'purview' | 'sidecar' | 'drive'; external_id: string; external_name: string | null; status: 'labelled' | 'encrypted' }

// ---------- readers (metadata only) ----------
function readAt(fd: number, pos: number, len: number): Buffer { const b = Buffer.alloc(len); const n = readSync(fd, b, 0, len, pos); return b.subarray(0, n); }

/** Reads one entry of a zip by its name, using only the central directory (no other entry is read or inflated). */
export function zipEntry(file: string, name: string, maxBytes = 256 * 1024): Buffer | null {
  const fd = openSync(file, 'r');
  try {
    const size = fstatSync(fd).size;
    const tail = readAt(fd, Math.max(0, size - 65_557), Math.min(size, 65_557));
    const eocd = tail.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
    if (eocd < 0) return null;
    const cdSize = tail.readUInt32LE(eocd + 12), cdOff = tail.readUInt32LE(eocd + 16);
    if (cdSize > 4 * 1024 * 1024) return null;
    const cd = readAt(fd, cdOff, cdSize);
    for (let p = 0; p + 46 <= cd.length && cd.readUInt32LE(p) === 0x02014b50;) {
      const method = cd.readUInt16LE(p + 10), csize = cd.readUInt32LE(p + 20), nlen = cd.readUInt16LE(p + 28), elen = cd.readUInt16LE(p + 30), clen = cd.readUInt16LE(p + 32), off = cd.readUInt32LE(p + 42);
      if (cd.subarray(p + 46, p + 46 + nlen).toString('utf8') === name) {
        if (csize > maxBytes) return null;
        const lh = readAt(fd, off, 30);
        const data = readAt(fd, off + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28), csize);
        return method === 0 ? data : method === 8 ? inflateRawSync(data, { maxOutputLength: maxBytes }) : null;
      }
      p += 46 + nlen + elen + clen;
    }
    return null;
  } finally { closeSync(fd); }
}

const GUID = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';
/** MIP properties: MSIP_Label_<guid>_Name / _Enabled. Returns the label guid and display name when the label is enabled. */
export function parseMipProperties(text: string): { id: string; name: string | null } | null {
  const ids = [...text.matchAll(new RegExp(`MSIP_Label_(${GUID})_(?:Name|Enabled)`, 'g'))].map((m) => m[1]!.toLowerCase());
  for (const id of new Set(ids)) {
    const enabled = new RegExp(`MSIP_Label_${id}_Enabled[\\s\\S]{0,120}?>\\s*(?:<[^>]+>\\s*)*(true|false)`, 'i').exec(text);
    if (enabled && enabled[1]!.toLowerCase() === 'false') continue;
    const name = new RegExp(`MSIP_Label_${id}_Name[\\s\\S]{0,200}?<vt:lpwstr>([^<]{1,200})<`, 'i').exec(text) ?? new RegExp(`MSIP_Label_${id}_Name\\s*[:=(]\\s*[(<]?([^)>\\n\\r/]{1,200})`, 'i').exec(text);
    return { id, name: name?.[1]?.trim() ?? null };
  }
  return null;
}

export function readFileLabel(file: string): FileLabel | null {
  let st; try { st = statSync(file); } catch { return null; }
  if (!st.isFile() || st.size > MAX_FILE) return null;
  const sidecar = [`${file}.cortextrace-label`, `${file}.label`].find((f) => existsSync(f));
  if (sidecar) {
    try { const j = JSON.parse(readHead(sidecar, 4096)); if (typeof j.label === 'string' && j.label.length < 200) return { source: 'sidecar', external_id: j.label, external_name: j.label, status: 'labelled' }; } catch { /* ignore */ }
  }
  const ext = file.slice(file.lastIndexOf('.') + 1).toLowerCase();
  const fd = openSync(file, 'r');
  try {
    const head = readAt(fd, 0, 8);
    if (['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm'].includes(ext)) {
      if (head.subarray(0, 4).toString('hex') === 'd0cf11e0') return { source: 'purview', external_id: 'encrypted', external_name: null, status: 'encrypted' }; // protected package: no label readable, record the access only
      const xml = zipEntry(file, 'docProps/custom.xml');
      const m = xml ? parseMipProperties(xml.toString('utf8')) : null;
      return m ? { source: 'purview', external_id: m.id, external_name: m.name, status: 'labelled' } : null;
    }
    if (ext === 'pdf') {
      const tail = readAt(fd, Math.max(0, st.size - 512 * 1024), Math.min(st.size, 512 * 1024)).toString('latin1');
      const m = parseMipProperties(tail + readAt(fd, 0, Math.min(st.size, 256 * 1024)).toString('latin1'));
      if (m) return { source: 'purview', external_id: m.id, external_name: m.name, status: 'labelled' };
      if (/\/Encrypt\s/.test(tail)) return { source: 'purview', external_id: 'encrypted', external_name: null, status: 'encrypted' };
    }
    return null;
  } catch { return null; } finally { closeSync(fd); }
}
function readHead(f: string, n: number) { const fd = openSync(f, 'r'); try { return readAt(fd, 0, n).toString('utf8'); } finally { closeSync(fd); } }

// ---------- sources that need an API ----------
/** Microsoft Purview label definitions through Graph (read-only scope InformationProtectionPolicy.Read.All). */
export async function fetchPurviewLabels(fetchFn: Fetch, token: string): Promise<{ id: string; name: string }[]> {
  const r = await json(fetchFn, 'https://graph.microsoft.com/v1.0/security/dataSecurityAndGovernance/sensitivityLabels', { headers: { authorization: `Bearer ${token}` } });
  return (r.value ?? []).map((l: any) => ({ id: String(l.id).toLowerCase(), name: String(l.name ?? l.displayName ?? l.id) }));
}
/** Google Drive labels on one file (Drive API v3 listLabels); the file id comes from Drive for desktop. */
export async function fetchDriveLabels(fetchFn: Fetch, token: string, fileId: string): Promise<{ id: string; name: string }[]> {
  const r = await json(fetchFn, `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}/listLabels`, { headers: { authorization: `Bearer ${token}` } });
  return (r.labels ?? []).map((l: any) => ({ id: String(l.id), name: String(l.fields ? Object.values(l.fields as Record<string, any>)[0]?.displayName ?? l.id : l.id) }));
}

/** Name-based starting point for the mapping table; admins edit it. Unknown names fail closed to confidential. */
export function guessClass(name: string | null): DataClass {
  const n = (name ?? '').toLowerCase();
  if (/highly|restricted|secret|top/.test(n)) return 'restricted';
  if (/public/.test(n)) return 'public';
  if (/general|internal|non-?business/.test(n)) return 'internal';
  return 'confidential';
}

/** LLM API endpoints reached over the internet; labelled data may only go to configured internal endpoints. */
const PUBLIC_LLM = /(?:^|\.)(?:api\.openai\.com|chatgpt\.com|api\.anthropic\.com|claude\.ai|generativelanguage\.googleapis\.com|gemini\.google\.com|api\.mistral\.ai|api\.cohere\.(?:com|ai)|api\.groq\.com|api\.together\.xyz|api\.x\.ai|api\.deepseek\.com|openrouter\.ai|api\.perplexity\.ai|copilot\.microsoft\.com|api\.githubcopilot\.com)$/i;
const globRe = (p: string) => new RegExp(`^${p.toLowerCase().replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);

export interface LabelsHost { db: () => DatabaseSync; cfg: () => Config; now: () => number; audit: (a: AuditInput) => unknown; fetch: () => Fetch; credentials: () => CredentialResolver }
export interface MappingRow { source: string; external_label_id: string; external_name: string; classification: DataClass; created_at: number; created_by: string }

export class LabelService {
  private h: LabelsHost;
  private cache = new Map<string, { sig: string; label: FileLabel | null }>();
  private session = new Map<string, { cls: DataClass; name: string | null; at: number }>();
  private flagged = new Set<string>();
  constructor(h: LabelsHost) { this.h = h; }

  mappings(): MappingRow[] { return this.h.db().prepare('SELECT * FROM wse_label_mappings ORDER BY source, external_name').all() as unknown as MappingRow[]; }
  saveMapping(m: { source: string; external_label_id: string; external_name: string; classification: DataClass }, ctx: ChangeContext) {
    if (!DATA_CLASSES.includes(m.classification)) throw new Error('unknown classification');
    const id = m.external_label_id.toLowerCase().slice(0, 200);
    const cur = this.h.db().prepare('SELECT classification FROM wse_label_mappings WHERE source = ? AND external_label_id = ?').get(m.source, id) as { classification: DataClass } | undefined;
    checkChange(ctx, cur && RANK[m.classification] < RANK[cur.classification] ? [`lower the classification of label ${m.external_name} from ${cur.classification} to ${m.classification}`] : []);
    this.h.audit({ actor: ctx.actor, action: 'label_mapping.saved', category: 'policy', target: `${m.source}:${m.external_name}`, before: cur, after: { classification: m.classification }, reason: ctx.reason ?? null });
    this.h.db().prepare(`INSERT INTO wse_label_mappings (source, external_label_id, external_name, classification, created_at, created_by) VALUES (?,?,?,?,?,?)
      ON CONFLICT(source, external_label_id) DO UPDATE SET external_name = excluded.external_name, classification = excluded.classification`).run(m.source, id, m.external_name.slice(0, 200), m.classification, this.h.now(), ctx.actor.id);
  }
  removeMapping(source: string, id: string, ctx: ChangeContext) {
    checkChange(ctx, [`remove the label mapping ${id}`]);
    this.h.audit({ actor: ctx.actor, action: 'label_mapping.removed', category: 'policy', target: `${source}:${id}`, reason: ctx.reason ?? null });
    this.h.db().prepare('DELETE FROM wse_label_mappings WHERE source = ? AND external_label_id = ?').run(source, id.toLowerCase());
  }
  /** POST /v2/connectors/purview/sync: new labels arrive with a name-based guess; existing mappings are kept. */
  async syncPurview(token: string, ctx: ChangeContext) {
    if (!this.h.cfg().labels.sources.purview) throw new Error('Purview labels are switched off (labels.sources.purview)');
    const labels = await fetchPurviewLabels(this.h.fetch(), token);
    let added = 0;
    for (const l of labels) {
      if (this.h.db().prepare('SELECT 1 FROM wse_label_mappings WHERE source = ? AND external_label_id = ?').get('purview', l.id)) continue;
      this.h.db().prepare('INSERT INTO wse_label_mappings (source, external_label_id, external_name, classification, created_at, created_by) VALUES (?,?,?,?,?,?)').run('purview', l.id, l.name.slice(0, 200), guessClass(l.name), this.h.now(), ctx.actor.id);
      added++;
    }
    this.h.audit({ actor: ctx.actor, action: 'label_mapping.synced', category: 'policy', target: 'purview', after: { labels: labels.length, added } });
    return { labels: labels.length, added };
  }

  classOf(l: FileLabel): DataClass {
    if (l.status === 'encrypted') return 'confidential';
    const row = this.h.db().prepare('SELECT classification FROM wse_label_mappings WHERE source = ? AND (external_label_id = ? OR lower(external_name) = lower(?))').get(l.source, l.external_id.toLowerCase(), l.external_name ?? '') as { classification: DataClass } | undefined;
    return row?.classification ?? guessClass(l.external_name);
  }

  /** Engine-assigned: file reads of labelled files set the event's classification and remember the session's highest label. */
  annotate(e: AgentEvent): void {
    const p = e.payload as Record<string, unknown>;
    if (!['file_read', 'file_modified', 'file_created'].includes(e.event_type) || typeof p.path !== 'string') return;
    const src = this.h.cfg().labels.sources;
    if (!src.purview && !src.sidecar) return;
    let sig = ''; try { const st = statSync(p.path); sig = `${st.mtimeMs}:${st.size}`; } catch { return; }
    let hit = this.cache.get(p.path);
    if (!hit || hit.sig !== sig) {
      hit = { sig, label: readFileLabel(p.path) };
      if (this.cache.size > 5000) this.cache.clear();
      this.cache.set(p.path, hit);
    }
    const l = hit.label;
    if (!l || (l.source === 'purview' && !src.purview) || (l.source === 'sidecar' && !src.sidecar)) return;
    const cls = this.classOf(l);
    if (!e.classification || RANK[cls] > RANK[e.classification]) e.classification = cls;
    e.security_labels = [...new Set([...e.security_labels, `label:${l.status === 'encrypted' ? 'encrypted' : l.external_name ?? l.external_id}`])].slice(0, 64);
    const sid = e.session_id ?? `agent:${e.agent_id}`;
    const cur = this.session.get(sid);
    if (!cur || RANK[cls] >= RANK[cur.cls]) this.session.set(sid, { cls, name: l.external_name, at: e.timestamp });
    if (this.session.size > 5000) this.session.clear();
  }
  sessionLabel(sid: string | null) { return sid ? this.session.get(sid) ?? null : null; }

  private violation(e: AgentEvent): { host: string; cls: DataClass; name: string | null } | null {
    const l = this.sessionLabel(e.session_id ?? `agent:${e.agent_id}`);
    if (!l) return null;
    const cfg = this.h.cfg().labels;
    if (!cfg.block_public_llm_for.includes(l.cls)) return null;
    const p = e.payload as Record<string, unknown>;
    let host = typeof p.host === 'string' ? p.host : typeof p.url === 'string' ? (() => { try { return new URL(p.url as string).hostname; } catch { return ''; } })() : '';
    host = host.toLowerCase();
    if (!host || !PUBLIC_LLM.test(host) || cfg.internal_llm_hosts.some((g) => globRe(g).test(host))) return null;
    return { host, cls: l.cls, name: l.name };
  }
  /** Gate hint: restricted data may only go to approved internal LLM endpoints (CRITICAL: denied when the gate enforces). */
  gateHits(e: AgentEvent): GateHit[] {
    const v = this.violation(e);
    return v ? [{ rule_id: 'label.restricted_to_public_llm', name: 'Labelled data sent to a public LLM', severity: 'CRITICAL', reason: `This session read a ${v.cls} file${v.name ? ` (label ${v.name})` : ''}; ${v.host} is not an approved internal LLM endpoint.` }] : [];
  }
  readonly extension: DetectorExtension = (e, push) => {
    const v = this.violation(e);
    const sid = e.session_id ?? `agent:${e.agent_id}`;
    if (!v || this.flagged.has(`${sid}|${v.host}`)) return;
    this.flagged.add(`${sid}|${v.host}`);
    push({
      rule_id: 'label.restricted_to_public_llm', rule_name: 'Labelled data sent to a public LLM', severity: 'CRITICAL', dimension: 'data_access', classification: 'policy_violation',
      reason: `A session that read a ${v.cls} file${v.name ? ` (label ${v.name})` : ''} contacted the public LLM endpoint ${v.host}.`, recommended_action: 'Use the approved internal LLM for this data, or stop the session.',
      attack: ['T1567', 'AML.T0057', 'AML.T0024'], evidence: [`label: ${v.name ?? v.cls}`, `destination: ${v.host}`],
    });
  };
}

export { ConnectorError };
