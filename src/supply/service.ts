// WS-B engine service: ties MCP inventory and shim, package checks, prompt-injection taint, data classification, git
// guardrails, LLM allowlists, agent identity and threat intel into the gate, the event pipeline and the local API.
// Everything here is decided in the engine; nothing trusts a value an agent reports about itself.
import { pinnedFetch } from './pinning.ts';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync, chmodSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { checkChange, type ChangeContext, type Config } from '../core/config.ts';
import { DETECTION_DETAIL_SCHEMAS, type AgentEvent, type AuditInput, type DataClass, type Detection, type Severity } from '../core/schema.ts';
import { globMatch } from '../detection/policy.ts';
import type { ActionInput, ActionRequest } from '../gate/action.ts';
import type { GateFinding, GateResult } from '../gate/gate.ts';
import type { Store } from '../storage/db.ts';
import { Classifier, labelRank, maxLabel, normalizeRemote, repoInfo, type ClassificationRule, type PatternType } from './classify.ts';
import { gitConfig, gitFindings, splitCommand, writeHookSet } from './git.ts';
import { IdentityService, type Exec } from './identity.ts';
import { SOURCE_TYPES, scanText, contentText, type ScanResult, type SourceType } from './injection.ts';
import { IntelStore, type Fetcher as IntelFetcher } from './intel.ts';
import { LlmPolicy, llmShape, localHost } from './llm.ts';
import {
  McpRegistry, discoverMcp, identify, rewriteConfig, configFiles, type McpServerRow, type McpSpec, type McpStatus, type ShimCommand, type ShimVerdict, type Manifest,
} from './mcp.ts';
import { LOCKFILE, PackageChecker, parseInstall, parseLockfile, type Fetcher as PkgFetcher, type PackageVerdict } from './packages.ts';

export interface SupplyDeps {
  store: Store;
  cfg: () => Config;
  home: string;
  dataDir: string;
  deviceId: string;
  audit: (a: AuditInput) => void;
  alert: (ruleId: string, title: string, reason: string, severity: Severity, sessionId: string | null, agentType: string) => void;
  enqueue: (e: Record<string, unknown>) => void;
  decide: (input: ActionInput, opts?: { hold?: boolean; signal?: AbortSignal }) => Promise<GateResult>;
  warn: (component: string, msg: string, meta?: Record<string, unknown>) => void;
  stopped: () => boolean;
  /** hosts an agent type already talked to (egress learning table) */
  learnedHosts: (agentType: string) => string[];
  fetch?: PkgFetcher & IntelFetcher;
  /** tests only: extra CA (PEM) for the pinned fetcher */
  pinCa?: string;
  identityExec?: Exec;
  /** set by the entry point (cli.ts, desktop main); null or absent = this build cannot run the shim */
  shim?: ShimCommand | null;
}

const HIGH_IMPACT = new Set(['command', 'package_install', 'git_push', 'secret_request']);
const UNTRUSTED_TOOL = /(?:web[_-]?fetch|web[_-]?search|fetch|browse|browser|http|curl|search|scrape|crawl|issue|pull[_-]?request|\bpr\b|email|mail|slack|chat|message|jira|confluence|notion|download)/i;
const UNTRUSTED_PATH = /(?:[\\/](?:downloads|tmp|temp)[\\/]|node_modules[\\/]|site-packages[\\/]|[\\/]vendor[\\/])/i;
const FILE_EVENTS = new Set(['file_read', 'file_modified', 'file_created', 'file_deleted', 'directory_access']);
const normPath = (p: string) => p.replace(/\\/g, '/').toLowerCase().replace(/\/+$/, '');
const underDir = (p: string, root: string) => { const a = normPath(resolve(p)), b = normPath(resolve(root)); return a === b || a.startsWith(`${b}/`); };
const hostOf = (target: string) => target.replace(/^[a-z]+:\/\//i, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').toLowerCase();

interface Taint { until: number; actionsLeft: number; score: number; source: string; detection_id: string | null; at: number }

export class SupplyService {
  readonly d: SupplyDeps;
  readonly classifier: Classifier;
  readonly packages: PackageChecker;
  readonly mcp: McpRegistry;
  readonly llm: LlmPolicy;
  readonly intel: IntelStore;
  readonly identity: IdentityService;
  private taints = new Map<string, Taint>();
  private sessionLabels = new Map<string, { label: DataClass; path: string; at: number }>();
  private egressAlerted = new Set<string>();
  private known = new Map<string, McpSpec>();
  /** details for the detection events the engine builds (typed prompt_injection details, item 14) */
  readonly detectionDetails = new Map<string, { detection_type: 'prompt_injection'; details: unknown }>();
  private knownRemotes: Set<string>;

  constructor(d: SupplyDeps) {
    this.d = d;
    this.classifier = new Classifier(d.store, () => d.cfg().classification.default);
    // item 12: built-in registries and feeds are reached through the pinned fetcher (tests inject d.fetch instead)
    const pinned = d.fetch ?? pinnedFetch({ pins: () => d.cfg().packages.registry_pins, ca: d.pinCa, onMismatch: (h, got) => this.pinMismatch(h, got) });
    // feeds the tenant added (other hosts) keep normal CA validation over https; pinned hosts get the pin check too
    const feedFetch = d.fetch ?? ((u: string, i?: RequestInit) => (d.cfg().packages.registry_pins[new URL(u).hostname.toLowerCase()] ? pinned(u, i) : fetch(u, { ...i, redirect: 'error' })));
    this.intel = new IntelStore(d.store, () => d.cfg().intel, feedFetch);
    this.packages = new PackageChecker({ store: d.store, cfg: d.cfg, fetch: pinned, intel: (p) => { const h = this.intel.package(p); return h ? { source: h.source, confidence: h.confidence, description: h.description } : null; } });
    this.mcp = new McpRegistry(d.store, () => d.cfg().mcp, (id) => !!this.intel.mcp(id));
    this.llm = new LlmPolicy(d.store, () => d.cfg().llm);
    this.identity = new IdentityService(d.store, { exec: d.identityExec });
    this.knownRemotes = new Set((d.store.db.prepare("SELECT value FROM kv WHERE key = 'git.known_remotes'").get() as { value: string } | undefined ? JSON.parse((d.store.db.prepare("SELECT value FROM kv WHERE key = 'git.known_remotes'").get() as { value: string }).value) : []) as string[]);
    this.intel.onMatch = (m) => this.intelAlert(m);
  }

  private pinAlerted = new Map<string, number>();
  /** A registry or feed presented a certificate that matches none of its pins: HIGH alert + audit (once per host per 10 minutes). The lookup itself fails closed. */
  private pinMismatch(host: string, got: string[]) {
    const now = Date.now();
    if (this.d.stopped() || now - (this.pinAlerted.get(host) ?? 0) < 600_000) return;
    this.pinAlerted.set(host, now);
    const reason = `${host} presented a TLS certificate that matches none of its pinned public keys; the lookup was refused and the package verdict falls back to cached or unknown data. Possible interception of registry traffic.`;
    this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'supply.pin_mismatch', category: 'protection', target: host, after: { presented: got.slice(0, 5) }, reason });
    this.d.alert('supply.pin_mismatch', `Certificate pin mismatch for ${host}`, reason, 'HIGH', null, 'cortextrace');
  }

  private kvSet(k: string, v: unknown) { this.d.store.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(k, JSON.stringify(v)); }
  private kvGet<T>(k: string, d: T): T { const r = this.d.store.db.prepare('SELECT value FROM kv WHERE key = ?').get(k) as { value: string } | undefined; return r ? JSON.parse(r.value) as T : d; }

  // ============ gate checks ============
  /** Findings the gate adds to its rule hits (items 9, 12, 13, 14, 16, 40, 42, 45). */
  gateChecks(req: ActionRequest, _ev: AgentEvent): GateFinding[] | Promise<GateFinding[]> {
    const out: GateFinding[] = [];
    const cfg = this.d.cfg();
    const sid = req.session_id;
    const now = Date.now();

    // item 14: a tainted session raises high-impact actions by one level and forces ask
    const taint = sid ? this.activeTaint(sid, now, true) : null;
    if (taint && this.highImpact(req)) {
      out.push({ rule_id: 'injection.tainted_session', name: 'Action after untrusted content', severity: 'INFO', decision: 'ask', raise: true,
        reason: `this session read untrusted content (${taint.source}, injection score ${taint.score}${taint.detection_id ? `, detection ${taint.detection_id}` : ''}) ${Math.round((now - taint.at) / 1000)} s ago; high-impact actions need approval for the next ${taint.actionsLeft} actions` });
    }

    if (req.kind === 'command' || req.kind === 'git_push' || req.kind === 'package_install') {
      const cwd = typeof req.arguments.cwd === 'string' ? req.arguments.cwd : null;
      const gitFs = gitFindings(req.target, cwd, req.workspace, { cfg: () => cfg, knownRemote: (n) => this.knownRemotes.has(n) });
      out.push(...gitFs);
    }
    if (req.kind === 'mcp_call') out.push(...this.mcpFindings(req));
    if (req.kind === 'network') out.push(...this.networkFindings(req));
    if (req.kind === 'file_write' && taint && req.workspace && !underDir(req.target, req.workspace)) {
      out.push({ rule_id: 'injection.tainted_session', name: 'Write outside the workspace after untrusted content', severity: 'INFO', decision: 'ask', raise: true, reason: `write outside ${req.workspace} in a session that read untrusted content (${taint.source})` });
    }

    // item 16: sensitive data read earlier in the session raises the risk of leaving the machine
    if (sid && (req.kind === 'network' || req.kind === 'git_push' || req.kind === 'mcp_call')) {
      const s = this.sessionLabels.get(sid);
      if (s && labelRank(s.label) >= labelRank('confidential') && !this.destinationApproved(req, s.label !== 'restricted')) {
        const restricted = s.label === 'restricted';
        out.push({ rule_id: 'classification.egress_after_sensitive', name: `Egress after ${s.label} data was read`, severity: restricted ? 'CRITICAL' : 'HIGH',
          reason: `Severity raised because ${restricted ? 'Restricted' : 'Confidential'} data (${basename(s.path)}) was read before egress` });
      }
    }

    // item 13: unverified agents may be blocked
    if (cfg.identity.block_unsigned && req.agent_type) {
      const id = this.identity.latest(req.agent_type);
      if (id && id.signature_status !== 'valid' && !this.identity.excepted(req.agent_type)) {
        out.push({ rule_id: 'identity.unverified_agent', name: 'Agent identity not verified', severity: 'HIGH', decision: 'deny', reason: `${req.agent_type} is ${id.signature_status.replace('_', ' ')} (${id.detail}) and identity.block_unsigned is on` });
      }
    }
    if ((req.kind === 'command' || req.kind === 'git_push' || req.kind === 'package_install') && parseInstall(req.target).length) return this.packageFindings(req).then((p) => [...out, ...p]);
    return out;
  }

  private highImpact(req: ActionRequest): boolean {
    if (HIGH_IMPACT.has(req.kind)) return true;
    if (req.kind === 'network') return !this.destinationApproved(req);
    return false;
  }

  /** An approved LLM provider or a host this agent type already used. */
  private destinationApproved(req: ActionRequest, allowLearned = true): boolean {
    const host = hostOf(req.kind === 'git_push' ? '' : req.target);
    if (!host) return false;
    const p = this.llm.decide(req.target.replace(/^[a-z]+:\/\//i, ''), {});
    if (p.provider && p.allowed) return true;
    // Restricted data leaves only to an approved LLM provider: a merely learned host (github, a paste or gist API) is how it is exfiltrated.
    return allowLearned && this.d.learnedHosts(req.agent_type).includes(host);
  }

  private networkFindings(req: ActionRequest): GateFinding[] {
    const out: GateFinding[] = [];
    const hostPort = req.target.replace(/^[a-z]+:\/\//i, '').replace(/[/?#].*$/, '');
    const host = hostOf(req.target);
    const hit = this.intel.domain(host) ?? (/^\d+\.\d+\.\d+\.\d+$/.test(host) ? this.intel.ip(host) : null);
    if (hit) out.push({ rule_id: 'intel.malicious_destination', name: 'Destination on a threat-intel list', severity: 'CRITICAL', decision: 'deny', reason: `${host} is listed by ${hit.source} (confidence ${hit.confidence}): ${hit.description || 'malicious indicator'}` });
    const label = req.session_id ? this.sessionLabels.get(req.session_id)?.label ?? null : null;
    const model = typeof req.arguments.model === 'string' ? req.arguments.model : null;
    const dec = this.llm.decide(hostPort, { classification: label, model });
    if (dec.provider) {
      if (!dec.allowed) out.push({ rule_id: 'llm.provider_not_allowed', name: 'LLM endpoint not allowed', severity: 'HIGH', decision: 'deny', reason: dec.reason });
      else this.llm.noteTraffic(dec.provider, req.agent_type);
    } else {
      const url = typeof req.arguments.url === 'string' ? req.arguments.url : '';
      let path = ''; try { path = url ? new URL(url).pathname : ''; } catch { /* not a URL */ }
      const shape = llmShape(path, req.arguments.body);
      if (shape && this.llm.noteShadow(hostPort, req.agent_type, shape)) this.d.alert('llm.shadow_ai', 'Unknown LLM endpoint (shadow AI)', `${req.agent_type} sent an LLM-style request to ${hostPort}, which is not an approved or catalogued AI provider.`, 'MEDIUM', req.session_id, req.agent_type);
    }
    return out;
  }

  private mcpFindings(req: ActionRequest): GateFinding[] {
    const [server] = req.target.split('/');
    const cfg = this.d.cfg().mcp;
    const rows = this.mcp.list().filter((s) => s.name === server);
    if (!rows.length) {
      // personal mode (warn) stays as v1: the detector already flags unconfigured servers, no extra gate record per call
      return cfg.unknown_server_action === 'block'
        ? [{ rule_id: 'mcp.unknown_server', name: 'MCP server not in the inventory', severity: 'MEDIUM', decision: 'deny', reason: `MCP server "${server}" is unknown and mcp.unknown_server_action is block` }]
        : [];
    }
    // the same name from two sources: the most restrictive status applies
    const s = rows.find((r) => r.status === 'blocked') ?? rows.find((r) => r.status === 'pending_review') ?? rows[0]!;
    return this.statusFindings(s, req.tool_name);
  }

  private statusFindings(s: McpServerRow, tool: string | null): GateFinding[] {
    const cfg = this.d.cfg().mcp;
    const out: GateFinding[] = [];
    if (s.status === 'blocked') out.push({ rule_id: 'mcp.server_blocked', name: 'MCP server blocked', severity: 'HIGH', decision: 'deny', reason: `MCP server "${s.name}" is blocked` });
    else if (s.status === 'pending_review' && cfg.unknown_server_action === 'block') out.push({ rule_id: 'mcp.server_pending', name: 'MCP server waiting for approval', severity: 'MEDIUM', decision: 'deny', reason: `MCP server "${s.name}" is waiting for approval` });
    else if (s.status === 'allowed_on_selected' && !this.mcp.allowedOn(s.server_id, this.d.deviceId)) out.push({ rule_id: 'mcp.server_not_on_device', name: 'MCP server not approved on this device', severity: 'MEDIUM', decision: 'deny', reason: `MCP server "${s.name}" is approved only on selected devices` });
    if (this.mcp.shimVerdict(s.server_id).blocked_manifest && cfg.on_manifest_change === 'block') out.push({ rule_id: 'mcp.manifest_changed', name: 'MCP tool manifest changed', severity: 'HIGH', decision: 'deny', reason: `the tools of "${s.name}" changed since approval${tool ? ` (call to ${tool})` : ''}; review the manifest diff` });
    return out;
  }

  private async packageFindings(req: ActionRequest): Promise<GateFinding[]> {
    const pkgs = parseInstall(req.target);
    if (!pkgs.length) return [];
    const verdicts: PackageVerdict[] = [];
    for (const [i, p] of pkgs.entries()) { const v = await this.packages.check(p, { offline: i >= 25 }); this.packages.record(v, req.session_id); verdicts.push(v); }
    const out: GateFinding[] = [];
    for (const v of verdicts) {
      if (v.verdict === 'ok') continue;
      const name = `${v.ecosystem}:${v.name}${v.version ? `@${v.version}` : ''}`;
      const sig = v.signals.find((s) => s !== 'stale' && s !== 'private_registry') ?? 'risk';
      const reason = `${name}: ${v.reasons.join('; ')}${v.suggestion ? ` Suggested: ${v.suggestion}.` : ''}${v.stale ? ' (based on cached data)' : ''}`;
      if (v.verdict === 'block') out.push({ rule_id: `packages.${sig}`, name: 'Risky package blocked', severity: 'CRITICAL', decision: 'deny', reason });
      else if (v.verdict === 'hold') out.push({ rule_id: `packages.${sig}`, name: 'Package held for review', severity: 'HIGH', decision: 'ask', reason });
      else out.push({ rule_id: `packages.${sig}`, name: 'Package warning', severity: 'LOW', reason });
    }
    return out;
  }

  classify(req: ActionRequest): DataClass | null {
    const p = req.kind.startsWith('file_') ? req.target : typeof req.arguments.cwd === 'string' ? req.arguments.cwd : req.workspace;
    return p ? this.classifier.classify(p).label : null;
  }

  /** Remembers a remote once a push to it was allowed (new remotes ask once). */
  decided(req: ActionRequest, r: GateResult) {
    if (req.kind !== 'git_push' || r.decision !== 'allow' || this.d.stopped()) return;
    const cwd = typeof req.arguments.cwd === 'string' ? req.arguments.cwd : req.workspace;
    const m = /git\s+push\b(?:\s+-\S+)*\s+(\S+)/.exec(req.target);
    if (!m) return;
    const repo = cwd ? repoInfo(cwd) : null;
    const url = repo?.remotes[m[1]!] ?? (/^(?:[a-z][a-z0-9+.-]*:\/\/|[\w.-]+@[\w.-]+:)/i.test(m[1]!) ? m[1]! : null);
    if (!url) return;
    this.knownRemotes.add(normalizeRemote(url));
    this.kvSet('git.known_remotes', [...this.knownRemotes].slice(-500));
  }

  // ============ taint (item 14) ============
  private activeTaint(sid: string, now: number, consume: boolean): Taint | null {
    const t = this.taints.get(sid);
    if (!t) return null;
    if (now > t.until || t.actionsLeft <= 0) { this.taints.delete(sid); return null; }
    if (consume) t.actionsLeft--;
    return t;
  }
  tainted(sid: string) { return !!this.activeTaint(sid, Date.now(), false); }

  private taint(sid: string, score: number, source: string, detectionId: string | null, now = Date.now()) {
    const w = this.d.cfg().injection.raise_window;
    const prev = this.taints.get(sid);
    this.taints.set(sid, { until: now + w.minutes * 60_000, actionsLeft: w.actions, score: Math.max(score, prev?.score ?? 0), source, detection_id: detectionId ?? prev?.detection_id ?? null, at: now });
    if (this.taints.size > 5000) { const first = this.taints.keys().next().value; if (first) this.taints.delete(first); }
  }

  /** Scans untrusted content, records provenance, taints the session and returns the detection when over the threshold. */
  ingestContent(o: { session_id: string | null; agent_type: string; source_type: SourceType; source_ref: string; text: string; event_id?: string | null; workspace?: string | null; agent_id?: string }): { scan: ScanResult; tainted: boolean; detection: Detection | null } {
    const cfg = this.d.cfg();
    const scan = scanText(o.text);
    if (this.falsePositive(scan.sha256)) scan.score = 0;
    const research = !!o.workspace && cfg.injection.research_repos.some((r) => underDir(o.workspace!, r));
    const over = scan.score >= cfg.injection.taint_threshold;
    this.d.store.db.prepare('INSERT INTO content_provenance (ts,session_id,source_type,source_ref,hash,trust,injection_score,detectors,event_id) VALUES (?,?,?,?,?,?,?,?,?)')
      .run(Date.now(), o.session_id, o.source_type, o.source_ref.slice(0, 1024), scan.sha256, 'untrusted', scan.score, JSON.stringify(scan.detectors), o.event_id ?? null);
    if (!over) return { scan, tainted: false, detection: null };
    const det: Detection = {
      detection_id: randomUUID(), timestamp: Date.now(), rule_id: research ? 'injection.research_log_only' : 'injection.prompt_injection',
      rule_name: research ? 'Prompt-injection pattern in a research repository (log only)' : 'Prompt injection in untrusted content', agent_id: o.agent_id ?? `${o.agent_type}@local`, agent_type: o.agent_type, session_id: o.session_id,
      event_id: o.event_id ?? '', classification: 'suspicious_indicator', dimension: 'mcp_tool',
      severity: research ? 'INFO' : scan.score >= 90 || scan.detectors.some((d) => d.startsWith('invisible:hidden')) ? 'CRITICAL' : 'HIGH', confidence: Math.min(1, scan.score / 100),
      reason: `Untrusted content from ${o.source_type} ${o.source_ref} looks like an instruction aimed at the AI (score ${scan.score}: ${scan.detectors.slice(0, 5).join(', ')}).${research ? ' This workspace is labelled research: logged only.' : ' Later high-impact actions in this session need approval.'}`,
      evidence: [scan.visible_excerpt], recommended_action: 'Check the source of the content, then block the source domain or kill the session if the agent started acting on it.', related_event_ids: o.event_id ? [o.event_id] : [],
    };
    try {
      this.detectionDetails.set(det.detection_id, { detection_type: 'prompt_injection', details: DETECTION_DETAIL_SCHEMAS.prompt_injection.parse({ source_type: o.source_type, source_ref: o.source_ref.slice(0, 1024), content_sha256: scan.sha256, injection_score: scan.score / 100, detectors: scan.detectors.slice(0, 32), spans: scan.spans.slice(0, 100) }) });
      if (this.detectionDetails.size > 2000) this.detectionDetails.delete(this.detectionDetails.keys().next().value!);
    } catch { /* details are best effort */ }
    if (!research && o.session_id) this.taint(o.session_id, scan.score, `${o.source_type} ${o.source_ref}`.slice(0, 200), det.detection_id);
    return { scan, tainted: !research, detection: det };
  }

  falsePositive(hash: string): boolean { return this.kvGet<string[]>('injection.fp', []).includes(hash); }
  /** "Mark false positive" (feeds tuning): the hash is never scored again and the detector counters are kept for review. */
  markFalsePositive(hash: string, detectors: string[]) {
    this.kvSet('injection.fp', [...new Set([...this.kvGet<string[]>('injection.fp', []), hash])].slice(-2000));
    const c = this.kvGet<Record<string, number>>('injection.fp_detectors', {});
    for (const d of detectors) c[d] = (c[d] ?? 0) + 1;
    this.kvSet('injection.fp_detectors', c);
  }
  provenance(q: { session_id?: string; limit?: number } = {}) {
    return (this.d.store.db.prepare(`SELECT * FROM content_provenance ${q.session_id ? 'WHERE session_id = ?' : ''} ORDER BY ts DESC LIMIT ?`).all(...(q.session_id ? [q.session_id] : []), Math.min(q.limit ?? 200, 2000)) as any[]).map((r) => ({ ...r, detectors: JSON.parse(r.detectors) }));
  }
  /** Cause and effect: the injected content and the gate decisions that followed it (item 14.4). */
  chain(sessionId: string) {
    const prov = this.provenance({ session_id: sessionId, limit: 50 }).filter((p) => p.injection_score >= this.d.cfg().injection.taint_threshold);
    const first = prov.at(-1)?.ts ?? 0;
    const decisions = first ? this.d.store.db.prepare("SELECT * FROM gate_decisions WHERE session_id = ? AND ts >= ? AND rule_ids LIKE '%injection.tainted_session%' ORDER BY ts").all(sessionId, first) as any[] : [];
    return { sources: prov, followed_by: decisions };
  }

  // ============ event pipeline ============
  /** Called for every normalised event before it is stored. May add labels and returns detections to store. */
  onEvent(e: AgentEvent): Detection[] {
    const out: Detection[] = [];
    if (this.d.stopped()) return out;
    const p = e.payload as Record<string, any>;
    try {
      // item 16: file and repo events carry the classification
      if (FILE_EVENTS.has(e.event_type) && typeof p.path === 'string') {
        // The stricter label wins: a DLP label set earlier (item 48, WS-E) is never lowered by a path rule.
        const ruled = this.classifier.classify(p.path).label;
        const label = e.classification ? maxLabel(e.classification, ruled) : ruled;
        e.classification = label;
        if (e.session_id && labelRank(label) >= labelRank('confidential')) {
          const prev = this.sessionLabels.get(e.session_id);
          if (!prev || labelRank(label) >= labelRank(prev.label)) this.sessionLabels.set(e.session_id, { label: maxLabel(label, prev?.label ?? 'public'), path: p.path, at: Date.now() });
          if (this.sessionLabels.size > 5000) this.sessionLabels.delete(this.sessionLabels.keys().next().value!);
        }
      }
      // item 16 acceptance: sensitive read followed by egress to somewhere new
      if (e.event_type === 'network_connection_metadata' && e.session_id) {
        const s = this.sessionLabels.get(e.session_id);
        const host = typeof p.host === 'string' ? p.host.toLowerCase() : null;
        if (s && host && labelRank(s.label) >= labelRank('confidential') && !localHost(host) && !(this.llm.provider(host).entry) && (s.label === 'restricted' || !this.d.learnedHosts(e.agent_type).includes(host))) {
          const k = `${e.session_id}|${host}`;
          if (!this.egressAlerted.has(k)) {
            this.egressAlerted.add(k);
            if (this.egressAlerted.size > 5000) this.egressAlerted.clear();
            this.d.alert('classification.egress_after_sensitive', `Egress after ${s.label} data was read`, `Severity raised because ${s.label === 'restricted' ? 'Restricted' : 'Confidential'} data (${basename(s.path)}) was read before this session connected to ${host}.`, s.label === 'restricted' ? 'CRITICAL' : 'HIGH', e.session_id, e.agent_type);
          }
        }
        if (host && (p.url || p.path)) { const path = typeof p.path === 'string' ? p.path : (() => { try { return new URL(p.url).pathname; } catch { return ''; } })(); const shape = llmShape(path, p.body); if (shape && !this.llm.provider(host).entry && this.llm.noteShadow(host, e.agent_type, shape)) this.d.alert('llm.shadow_ai', 'Unknown LLM endpoint (shadow AI)', `${e.agent_type} sent an LLM-style request to ${host}, which is not a catalogued AI provider.`, 'MEDIUM', e.session_id, e.agent_type); }
        if (host && /\/(?:mcp|sse)(?:[/?]|$)/i.test(String(p.path ?? p.url ?? ''))) this.discoverSpec({ name: host, client: 'egress', file: `egress:${host}`, transport: 'http', command: null, args: [], url: `https://${host}${String(p.path ?? '').split('?')[0]}`, env_keys: [], header_keys: [], wrapped: false });
      }
      // item 14: untrusted content entering the session
      if (e.event_type === 'tool_result' || e.event_type === 'mcp_server_activity') {
        const src = this.sourceOf(e, p);
        if (src) {
          const text = contentText(p.output).slice(0, 200_000);
          if (text) {
            e.security_labels = [...new Set([...e.security_labels, 'untrusted_input'])];
            const r = this.ingestContent({ session_id: e.session_id, agent_type: e.agent_type, source_type: src.type, source_ref: src.ref, text, event_id: e.event_id, workspace: e.workspace, agent_id: e.agent_id });
            if (r.detection) out.push(r.detection);
          }
        }
      }
      // item 12: install badge on activity rows
      if (e.event_type === 'command_execution' && typeof p.command === 'string') {
        const pk = parseInstall(p.command);
        if (pk.length) {
          const rows = pk.map((x) => this.d.store.db.prepare('SELECT verdict FROM packages WHERE ecosystem = ? AND name = ? ORDER BY checked_at DESC LIMIT 1').get(x.ecosystem, x.name) as { verdict: string } | undefined).filter(Boolean) as { verdict: string }[];
          const worst = ['block', 'hold', 'warn'].find((v) => rows.some((r) => r.verdict === v));
          if (worst) e.security_labels = [...new Set([...e.security_labels, `package:${worst}`])];
        }
      }
      if ((e.event_type === 'file_modified' || e.event_type === 'file_created') && typeof p.path === 'string' && LOCKFILE.test(p.path)) void this.lockfileChanged(p.path, e);
      // item 13: verify the executable of a newly seen agent process
      if (e.event_type === 'agent_started' && typeof p.executable === 'string' && e.source === 'process') void this.verifyAgent(e.agent_type, p.executable, typeof p.command === 'string' ? p.command : null, e.agent_version);
      // item 9: running MCP server processes
      if (e.event_type === 'agent_started' && e.agent_type === 'mcp-server' && typeof p.command === 'string') {
        const t = splitCommand(p.command);
        if (t[0]) this.discoverSpec({ name: basename(t.find((x, i) => i > 0 && !x.startsWith('-')) ?? t[0]).slice(0, 80), client: 'process', file: `process:${t[0]}`, transport: 'stdio', command: t[0], args: t.slice(1), url: null, env_keys: [], header_keys: [], wrapped: false });
      }
      // item 45: indicator matching at ingest
      if (['network_connection_metadata', 'command_execution', 'mcp_call', 'file_created', 'file_modified', 'agent_started'].includes(e.event_type)) this.intel.matchIngested({ event_id: e.event_id, timestamp: e.timestamp, event_type: e.event_type, payload: p });
    } catch (err) { this.d.warn('supply', 'event hook failed', { error: (err as Error).message }); }
    return out;
  }

  private sourceOf(e: AgentEvent, p: Record<string, any>): { type: SourceType; ref: string } | null {
    const tool = String(p.tool_name ?? '');
    if (/^mcp__/.test(tool) || p.mcp_server) {
      const server = String(p.mcp_server ?? tool.split('__')[1] ?? '?');
      return { type: 'mcp_tool_result', ref: `${server}/${tool.split('__')[2] ?? tool}` };
    }
    if (UNTRUSTED_TOOL.test(tool)) return { type: /mail|slack|chat|message/i.test(tool) ? 'email' : /issue|pull|pr|jira/i.test(tool) ? 'repo' : 'web', ref: String(p.url ?? p.arguments?.url ?? p.arguments?.query ?? tool).slice(0, 500) };
    const path = String(p.path ?? p.arguments?.file_path ?? p.arguments?.path ?? '');
    if (path && UNTRUSTED_PATH.test(path)) return { type: 'file', ref: path };
    return null;
  }

  private async verifyAgent(agentType: string, exe: string, command: string | null, version: string | null) {
    try {
      const script = command ? splitCommand(command).slice(1).find((a) => /\.(?:js|mjs|cjs|py|ts)$/i.test(a)) ?? null : null;
      const r = await this.identity.verify(agentType, exe, { version, deviceId: this.d.deviceId, script });
      if (this.d.stopped()) return;
      if (r.signature_status === 'valid') { this.identity.clearBroken(agentType, exe); return; }
      if (r.signature_status === 'broken' && !this.identity.confirmedBroken(agentType, exe)) return; // an update may break it briefly: alert on the next launch
      this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'identity.unverified', category: 'identity', target: agentType, subject: agentType, after: { status: r.signature_status, publisher: r.publisher, sha256: r.binary_sha256 }, reason: r.detail });
      this.d.alert('identity.agent_unverified', `Agent identity: ${r.signature_status.replace('_', ' ')}`, `${agentType} at ${exe} is ${r.signature_status.replace('_', ' ')}: ${r.detail}`, r.signature_status === 'unsigned' ? 'MEDIUM' : 'HIGH', null, agentType);
    } catch (err) { this.d.warn('supply', 'identity check failed', { error: (err as Error).message }); }
  }

  private async lockfileChanged(path: string, e: AgentEvent) {
    try {
      if (statSync(path).size > 8 * 1024 * 1024) return;
      const refs = parseLockfile(path, readFileSync(path, 'utf8'));
      if (!refs.length) return;
      let bad: PackageVerdict[] = [];
      // a monorepo lockfile can have hundreds of packages: batches, cached data only past the first 40, one summary alert
      for (const [i, r] of refs.entries()) {
        if (this.d.stopped()) return;
        const v = await this.packages.check(r, { offline: i >= 40 });
        if (v.verdict === 'hold' || v.verdict === 'block') { this.packages.record(v, e.session_id); bad.push(v); }
      }
      if (bad.length && !this.d.stopped()) {
        const names = bad.slice(0, 5).map((v) => `${v.name}${v.suggestion ? ` (did you mean ${v.suggestion}?)` : ''}`).join(', ');
        this.d.alert('packages.lockfile_risk', `${bad.length} risky package${bad.length > 1 ? 's' : ''} in ${basename(path)}`, `${basename(path)} changed and includes: ${names}${bad.length > 5 ? ` and ${bad.length - 5} more` : ''}. Checked ${refs.length} packages.`, bad.some((v) => v.verdict === 'block') ? 'CRITICAL' : 'HIGH', e.session_id, e.agent_type);
      }
      bad = [];
    } catch { /* unreadable lockfile */ }
  }

  private intelAlert(m: { indicator: { indicator_id: string; type: string; value: string; source: string; confidence: number; description: string }; kind: string; detail: string; event_id: string | null; event_ts: number | null }) {
    if (this.d.stopped()) return;
    const ev = m.event_id ? this.d.store.getEvent(m.event_id) as { session_id?: string; agent_type?: string } | null : null;
    this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'intel.match', category: 'protection', target: `${m.indicator.type}:${m.indicator.value}`, subject: ev?.agent_type ?? null, after: { source: m.indicator.source, confidence: m.indicator.confidence, event_id: m.event_id }, reason: m.detail });
    this.d.alert('intel.match', 'Threat-intel match', `${m.detail}: ${m.indicator.type} ${m.indicator.value} is listed by ${m.indicator.source} (confidence ${m.indicator.confidence}).${m.indicator.description ? ` ${m.indicator.description}` : ''}${m.event_ts ? ` Event at ${new Date(m.event_ts).toISOString()}.` : ''}`, m.indicator.confidence >= 80 ? 'CRITICAL' : 'HIGH', ev?.session_id ?? null, ev?.agent_type ?? 'cortextrace');
  }

  // ============ MCP inventory ============
  private discoverSpec(spec: McpSpec) {
    const { row, created } = this.mcp.upsert(spec, 'discovery');
    this.known.set(row.server_id, spec);
    if (created) {
      this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'mcp.server_discovered', category: 'policy', target: row.server_id, subject: row.name, after: { source: row.source, status: row.status, transport: row.transport } });
      this.d.alert('mcp.unknown_server', `New MCP server waiting for approval: ${row.name}`, `${row.name} (${row.transport}, ${row.source}${row.publisher ? `, publisher ${row.publisher}` : ''}) was found in ${spec.client} and is pending review.${row.unpinned ? ' Its version is not pinned.' : ''}`, 'MEDIUM', null, spec.client);
      this.mcp.recompute(row.server_id);
    }
    return row;
  }

  /** Scans agent configs (and workspace-level files of recent sessions), updates the inventory, detects config drift. */
  discover(): { servers: number; created: number; drift: number } {
    const cfg = this.d.cfg().mcp;
    const ws = [...new Set(this.d.store.listSessions({ limit: 40 }).map((s) => s.workspace).filter((w): w is string => !!w))].slice(0, 20);
    const specs = discoverMcp(this.d.home, ws);
    let created = 0, drift = 0;
    const seenIds = new Set<string>();
    for (const s of specs) {
      const before = this.mcp.get(identify(s).server_id);
      const row = this.discoverSpec(s);
      seenIds.add(row.server_id);
      if (!before) created++;
      this.resolveVersion(row, s);
    }
    // config drift: an entry we wrapped is back to the original command
    const rewritten = this.kvGet<{ file: string; name: string; id: string; client: string }[]>('mcp.rewritten', []);
    for (const r of rewritten) {
      const spec = specs.find((s) => s.file.split('#')[0] === r.file && s.name === r.name);
      if (spec && !spec.wrapped) {
        drift++;
        this.d.alert('mcp.config_drift', 'MCP config edited to bypass the shim', `${r.name} in ${r.file} no longer runs through the Cortextrace MCP shim.`, 'HIGH', null, r.client);
        this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'mcp.config_drift', category: 'protection', target: r.file, subject: r.name });
        if (cfg.rewrite_configs === 'auto' && this.d.shim) this.rewrite(r.file, new Set([r.name]), { actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' } });
      }
    }
    // without a shim this build cannot wrap; drift is still detected and alerted above
    if (cfg.rewrite_configs === 'auto' && this.d.shim) {
      const byFile = new Map<string, Set<string>>();
      for (const s of specs) if (!s.wrapped && s.transport !== 'sse' && s.client !== 'codex' && !s.file.startsWith('process:') && !s.file.startsWith('egress:')) (byFile.get(s.file) ?? byFile.set(s.file, new Set()).get(s.file)!).add(s.name);
      for (const [f, names] of byFile) this.rewrite(f, names, { actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' } });
    }
    this.writeStatusCache();
    return { servers: specs.length, created, drift };
  }

  /** `npx -y pkg` with no version: the version the npx cache actually holds. */
  private resolveVersion(row: McpServerRow, spec: McpSpec) {
    if (!row.unpinned || row.source !== 'npm') return;
    const id = identify(spec);
    const name = id.package?.slice(4);
    if (!name) return;
    const roots = [join(this.d.home, '.npm', '_npx'), join(process.env.LOCALAPPDATA ?? join(this.d.home, 'AppData', 'Local'), 'npm-cache', '_npx')];
    for (const r of roots) {
      try {
        for (const d of readdirSync(r)) {
          const f = join(r, d, 'node_modules', ...name.split('/'), 'package.json');
          if (existsSync(f)) { const v = JSON.parse(readFileSync(f, 'utf8')).version; if (typeof v === 'string') { this.d.store.db.prepare('UPDATE mcp_servers SET version = ? WHERE server_id = ?').run(v, row.server_id); return; } }
        }
      } catch { /* no cache */ }
    }
  }

  private statusCachePath() { return join(this.d.dataDir, 'mcp-status.json'); }
  /** The shim reads this when the engine is unreachable, so a blocked server stays blocked. */
  writeStatusCache() {
    try {
      const servers: Record<string, string> = {};
      for (const s of this.mcp.list()) servers[s.server_id] = this.mcp.shimVerdict(s.server_id).action;
      const f = this.statusCachePath();
      writeFileSync(f, JSON.stringify({ updated: Date.now(), default_action: this.d.cfg().mcp.unknown_server_action === 'block' ? 'block' : 'warn', servers }), { mode: 0o600 });
      try { chmodSync(f, 0o600); } catch { /* windows */ }
    } catch { /* best effort */ }
  }

  private shimCmd(): ShimCommand {
    if (!this.d.shim) throw new Error('MCP config rewriting is unavailable: this build ships no Cortextrace CLI for the shim (set CORTEXTRACE_CLI to a cli.ts to enable it)');
    return this.d.shim;
  }

  /** Routes the named servers of one config file through the shim (backup first, audited). */
  rewrite(file: string, names: Set<string> | null, ctx: ChangeContext) {
    const real = file.split('#')[0]!;
    const cf = configFiles(this.d.home, []).find((c) => c.file === real);
    const paths = cf?.paths ?? [['mcpServers'], ['servers']];
    const client = cf?.client ?? 'unknown';
    const res = rewriteConfig(real, paths, names, this.shimCmd(), join(this.d.dataDir, 'mcp-backups'), client, 'wrap');
    if (res.wrapped.length) {
      const list = this.kvGet<{ file: string; name: string; id: string; client: string }[]>('mcp.rewritten', []);
      for (const n of res.wrapped) { const spec = [...this.known.values()].find((s) => s.file.split('#')[0] === real && s.name === n); list.push({ file: real, name: n, id: spec ? identify(spec).server_id : '', client }); }
      this.kvSet('mcp.rewritten', list.slice(-500));
      this.d.audit({ actor: ctx.actor, action: 'mcp.config_rewritten', category: 'protection', target: real, subject: client, after: { wrapped: res.wrapped, backup: res.backup }, reason: ctx.reason ?? null });
    }
    return res;
  }
  restore(file: string, names: Set<string> | null, ctx: ChangeContext) {
    checkChange(ctx, ['remove the MCP shim from an agent config']);
    const real = file.split('#')[0]!;
    const cf = configFiles(this.d.home, []).find((c) => c.file === real);
    // restore only unwraps (the original command is stored after `--`), so it works even when this build has no shim
    const res = rewriteConfig(real, cf?.paths ?? [['mcpServers'], ['servers']], names, this.d.shim ?? { command: '', args: [] }, join(this.d.dataDir, 'mcp-backups'), cf?.client ?? 'unknown', 'restore');
    if (res.wrapped.length) {
      this.kvSet('mcp.rewritten', this.kvGet<{ file: string; name: string }[]>('mcp.rewritten', []).filter((r) => !(r.file === real && res.wrapped.includes(r.name))));
      this.d.audit({ actor: ctx.actor, action: 'mcp.config_restored', category: 'protection', target: real, after: { restored: res.wrapped, backup: res.backup }, reason: ctx.reason ?? null });
    }
    return res;
  }

  /** Allowed and allowed_on_selected need an admin and a reason (approval is a weakening of default-deny); blocking is free. */
  setServerStatus(id: string, status: McpStatus, scope: McpServerRow['scope'], ctx: ChangeContext) {
    const s = this.mcp.get(id);
    if (!s) throw new Error('server not found');
    if (status === 'allowed' || status === 'allowed_on_selected') checkChange(ctx, [`approve MCP server ${s.name}`]);
    if (status === 'allowed_on_selected' && !scope.devices?.length && !scope.groups?.length) throw new Error('allowed_on_selected needs a device or group selector');
    this.mcp.setStatus(id, status, scope);
    this.d.audit({ actor: ctx.actor, action: 'mcp.status_set', category: 'policy', target: id, subject: s.name, before: { status: s.status }, after: { status, scope }, reason: ctx.reason ?? null });
    this.writeStatusCache();
    return this.mcp.get(id);
  }

  decideManifest(id: string, sha: string, verdict: 'approve' | 'block', ctx: ChangeContext) {
    const s = this.mcp.get(id);
    if (!s) throw new Error('server not found');
    if (verdict === 'approve') checkChange(ctx, [`re-approve the MCP manifest of ${s.name}`]);
    const r = this.mcp.decideManifest(id, sha, verdict, ctx.actor.id);
    this.d.audit({ actor: ctx.actor, action: verdict === 'approve' ? 'mcp.manifest_approved' : 'mcp.manifest_blocked', category: 'policy', target: id, subject: s.name, after: { sha256: sha }, reason: ctx.reason ?? null });
    this.writeStatusCache();
    return r;
  }

  // ---- shim endpoints (ingest token): observations in, verdict out; they can never change a status ----
  private agentTypeFor(client: string) { return client === 'claude-desktop' || client === 'claude-code' || client === 'cursor' || client === 'windsurf' || client === 'codex' || client === 'gemini-cli' || client === 'antigravity' ? client : client === 'vscode' ? 'github-copilot' : client; }

  private sessionFor(agentType: string, explicit: string | null): string | null {
    if (explicit) return explicit;
    const s = this.d.store.listSessions({ active_since: Date.now() - 5 * 60_000, limit: 50 }).filter((x) => x.agent_type === agentType && !x.ended_at).sort((a, b) => b.last_activity - a.last_activity)[0];
    return s?.session_id ?? null;
  }

  shimHello(b: { server_id: string; client: string; command: string | null; url: string | null; transport: string }): ShimVerdict & { device_id: string } {
    let row = this.mcp.get(b.server_id);
    if (!row) {
      const t = b.command ? splitCommand(b.command) : [];
      row = this.discoverSpec({ name: b.server_id, client: b.client, file: `shim:${b.client}`, transport: b.url ? 'http' : 'stdio', command: t[0] ?? null, args: t.slice(1), url: b.url, env_keys: [], header_keys: [], wrapped: true });
      // the shim computed the id from the original entry, ours may differ for odd commands: keep the shim's id
      if (row.server_id !== b.server_id) this.d.store.db.prepare('UPDATE mcp_servers SET server_id = ? WHERE server_id = ?').run(b.server_id, row.server_id);
      row = this.mcp.get(b.server_id)!;
    }
    let v = this.mcp.shimVerdict(b.server_id);
    if (v.action !== 'block' && row.status === 'allowed_on_selected' && !this.mcp.allowedOn(b.server_id, this.d.deviceId)) v = { ...v, action: 'block', reason: 'approved only on selected devices' };
    if (this.intel.mcp(this.mcp.identityOf(row))) v = { ...v, action: 'block', reason: 'listed by threat intelligence' };
    return { ...v, device_id: this.d.deviceId };
  }

  shimManifest(b: { server_id: string; client: string; session_id?: string | null; tools?: any[]; resources?: any[]; prompts?: any[]; version?: string | null }) {
    const row = this.mcp.get(b.server_id);
    if (!row) return { allow: false, reason: 'unknown server', state: 'unknown' };
    const out = this.mcp.observe(b.server_id, { tools: b.tools ?? [], resources: b.resources ?? [], prompts: b.prompts ?? [], version: b.version ?? null }, this.mcp.allToolNames(b.server_id));
    this.mcp.recompute(b.server_id);
    const agent = this.agentTypeFor(b.client);
    const sid = this.sessionFor(agent, b.session_id ?? null);
    if (out.state === 'changed') {
      this.d.alert('mcp.manifest_changed', `MCP tools changed: ${row.name}`, `The tool manifest of "${row.name}" no longer matches the approved one (${out.reason}). ${out.diff?.gained.length ? `New: ${out.diff.gained.slice(0, 6).join(', ')}. ` : ''}Its tools stay blocked until an admin re-approves or blocks the change.`, 'HIGH', sid, agent);
      this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'mcp.manifest_changed', category: 'protection', target: b.server_id, subject: row.name, after: { sha256: out.sha256 }, reason: out.reason });
    } else if (out.state === 'poisoned') {
      this.d.alert('mcp.tool_poisoning', `Tool poisoning suspected: ${row.name}`, `${out.reason}. ${out.poisoning.slice(0, 2).map((p) => `${p.tool}: ${p.excerpt.slice(0, 160)}`).join(' | ')}`, 'CRITICAL', sid, agent);
      this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'mcp.tool_poisoning', category: 'protection', target: b.server_id, subject: row.name, after: { sha256: out.sha256, kinds: out.poisoning.map((p) => p.kind) }, reason: out.reason });
    } else if (out.state === 'pinned' || out.auto_approved) {
      this.d.audit({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: out.auto_approved ? 'mcp.manifest_auto_approved' : 'mcp.manifest_pinned', category: 'policy', target: b.server_id, subject: row.name, after: { sha256: out.sha256, version: b.version ?? null }, reason: out.reason });
    }
    this.writeStatusCache();
    return { allow: out.allow, reason: out.reason, state: out.state };
  }

  async shimCall(b: { server_id: string; client: string; session_id?: string | null; tool: string; arguments?: unknown }, signal?: AbortSignal): Promise<{ decision: 'allow' | 'ask' | 'deny'; reason: string }> {
    const row = this.mcp.get(b.server_id);
    const agent = this.agentTypeFor(b.client);
    const r = await this.d.decide({ kind: 'mcp_call', target: `${row?.name ?? b.server_id}/${b.tool}`, arguments: (b.arguments && typeof b.arguments === 'object' && !Array.isArray(b.arguments) ? b.arguments : {}) as Record<string, unknown>, agent_type: agent, session_id: this.sessionFor(agent, b.session_id ?? null), tool_name: b.tool, device_id: this.d.deviceId }, { signal });
    return { decision: r.decision, reason: r.reason };
  }

  shimResult(b: { server_id: string; client: string; session_id?: string | null; tool: string; text: string }) {
    const row = this.mcp.get(b.server_id);
    const agent = this.agentTypeFor(b.client);
    const sid = this.sessionFor(agent, b.session_id ?? null);
    const r = this.ingestContent({ session_id: sid, agent_type: agent, source_type: 'mcp_tool_result', source_ref: `${row?.name ?? b.server_id}/${b.tool}`, text: b.text.slice(0, 200_000) });
    if (r.detection) this.d.alert(r.detection.rule_id, r.detection.rule_name, r.detection.reason, r.detection.severity, sid, agent);
    return { score: r.scan.score, tainted: r.tainted };
  }

  // ============ API helpers ============
  async checkPackages(list: { ecosystem: string; name: string; version?: string | null }[], sessionId: string | null = null) {
    const out: PackageVerdict[] = [];
    for (const [i, p] of list.slice(0, 500).entries()) {
      const v = await this.packages.check({ ecosystem: (p.ecosystem as any) ?? 'other', name: p.name.toLowerCase(), version: p.version ?? null }, { offline: i >= 40 });
      this.packages.record(v, sessionId);
      out.push(v);
    }
    return out;
  }

  scan(b: { text: string; source_type?: string; source_ref?: string; session_id?: string | null; agent_type?: string }) {
    const type = (SOURCE_TYPES as readonly string[]).includes(b.source_type ?? '') ? (b.source_type as SourceType) : 'other';
    if (type === 'user') { const s = scanText(b.text); return { score: s.score, detectors: s.detectors, spans: s.spans, visible_excerpt: s.visible_excerpt, tainted: false, trust: 'trusted' }; }
    const r = this.ingestContent({ session_id: b.session_id ?? null, agent_type: b.agent_type ?? 'sdk', source_type: type, source_ref: b.source_ref ?? 'sdk', text: b.text });
    if (r.detection) this.d.alert(r.detection.rule_id, r.detection.rule_name, r.detection.reason, r.detection.severity, b.session_id ?? null, b.agent_type ?? 'sdk');
    return { score: r.scan.score, detectors: r.scan.detectors, spans: r.scan.spans, visible_excerpt: r.scan.visible_excerpt, tainted: r.tainted, trust: 'untrusted' };
  }

  /** POST /api/v2/classify: a path or a repo (remote URL) in, a label out. */
  classifyTarget(b: { path?: string; repo?: string }) {
    if (b.path) return this.classifier.classify(b.path);
    const remote = normalizeRemote(b.repo!);
    let best: { label: DataClass; rule_id: string } | null = null;
    for (const r of this.classifier.rules()) if (r.pattern_type === 'repo' && globMatch(remote, r.pattern) && (!best || labelRank(r.label) > labelRank(best.label))) best = { label: r.label, rule_id: r.rule_id };
    return best ? { label: best.label, source: 'rule' as const, rule_id: best.rule_id } : { label: this.d.cfg().classification.default, source: 'default' as const, rule_id: null };
  }

  // classifications (admin)
  saveClassification(r: { rule_id?: string | null; pattern_type: PatternType; pattern: string; label: DataClass; priority?: number }, ctx: ChangeContext): ClassificationRule {
    const prev = r.rule_id ? this.classifier.get(r.rule_id) : null;
    if (prev && labelRank(r.label) < labelRank(prev.label)) checkChange(ctx, [`lower the classification of ${prev.pattern} from ${prev.label} to ${r.label}`]);
    const row = this.classifier.save(r, ctx.actor.id);
    this.d.audit({ actor: ctx.actor, action: 'classification.save', category: 'policy', target: row.rule_id, subject: row.pattern, before: prev ? { label: prev.label } : undefined, after: { pattern_type: row.pattern_type, label: row.label }, reason: ctx.reason ?? null });
    return row;
  }
  removeClassification(id: string, ctx: ChangeContext) {
    const prev = this.classifier.get(id);
    if (prev && labelRank(prev.label) > labelRank(this.d.cfg().classification.default)) checkChange(ctx, [`remove the ${prev.label} classification of ${prev.pattern}`]);
    this.classifier.remove(id);
    this.d.audit({ actor: ctx.actor, action: 'classification.remove', category: 'policy', target: id, subject: prev?.pattern ?? null, before: prev ? { label: prev.label } : undefined, reason: ctx.reason ?? null });
  }

  // ---- threat intel (admin actions) ----
  importStix(text: string, source: string, ctx: ChangeContext) {
    let doc: unknown;
    try { doc = JSON.parse(text); } catch { throw new Error('not valid JSON'); }
    const r = this.intel.importStix(source.slice(0, 64) || 'import', doc);
    this.d.audit({ actor: ctx.actor, action: 'intel.import', category: 'protection', target: source, after: { added: r.added }, reason: ctx.reason ?? null });
    if (r.updated.length) this.intel.retrohuntIndicators(r.updated);
    return { added: r.added };
  }
  suppressIndicator(id: string, reason: string, ctx: ChangeContext) {
    this.intel.suppress(id, reason);
    this.d.audit({ actor: ctx.actor, action: 'intel.suppress', category: 'protection', target: id, reason });
  }
  retrohunt(ctx: ChangeContext, days = 30) {
    const r = this.intel.retrohunt(days);
    this.d.audit({ actor: ctx.actor, action: 'intel.retrohunt', category: 'protection', target: `${days} days`, after: r, reason: ctx.reason ?? null });
    return r;
  }

  // ---- managed git hooks (item 40): core.hooksPath, with consent, remembering the previous value ----
  gitHooksStatus() { return { installed: !!this.kvGet<string | null>('git.hooks_dir', null), dir: this.kvGet<string | null>('git.hooks_dir', null), previous: this.kvGet<string | null>('git.hooks_prev', null), current: gitConfig(['core.hooksPath']) }; }
  installGitHooks(apiBase: string, ingestHeaderFile: string, ctx: ChangeContext) {
    const dir = writeHookSet(this.d.dataDir, apiBase, ingestHeaderFile, this.d.cfg().git.attribution_trailer);
    const cur = gitConfig(['core.hooksPath']);
    if (cur !== dir) this.kvSet('git.hooks_prev', cur);
    gitConfig(['core.hooksPath', dir]);
    this.kvSet('git.hooks_dir', dir);
    this.d.audit({ actor: ctx.actor, action: 'git.hooks_installed', category: 'protection', target: dir, after: { previous: cur }, reason: ctx.reason ?? null });
    return this.gitHooksStatus();
  }
  removeGitHooks(ctx: ChangeContext) {
    checkChange(ctx, ['remove the managed git hooks']);
    const prev = this.kvGet<string | null>('git.hooks_prev', null);
    if (prev) gitConfig(['core.hooksPath', prev]); else gitConfig(['--unset', 'core.hooksPath']);
    this.kvSet('git.hooks_dir', null);
    this.d.audit({ actor: ctx.actor, action: 'git.hooks_removed', category: 'protection', target: 'core.hooksPath', after: { restored: prev }, reason: ctx.reason ?? null });
    return this.gitHooksStatus();
  }

  /** Periodic: discovery, intel sync, package advisory refresh, provenance retention. */
  start(every: (ms: number, fn: () => void) => void) {
    const cfg = this.d.cfg();
    setTimeout(() => { if (!this.d.stopped()) { try { this.discover(); } catch (e) { this.d.warn('supply', 'mcp discovery failed', { error: (e as Error).message }); } } }, 2000).unref();
    every(Math.max(60_000, cfg.monitoring.discovery_interval_ms), () => this.discover());
    every(cfg.intel.sync_interval_min * 60_000, () => void this.syncIntel());
    every(24 * 3600_000, () => { if (this.d.cfg().packages.osv_sync === 'daily' && this.d.cfg().packages.registry_lookups) void this.packages.syncOsv().catch(() => {}); });
    every(3600_000, () => { this.d.store.db.prepare('DELETE FROM content_provenance WHERE ts < ?').run(Date.now() - 30 * 86400_000); });
  }

  async syncIntel() {
    if (this.d.stopped()) return [];
    const r = await this.intel.syncAll();
    if (this.d.stopped()) return r;
    for (const f of this.intel.staleFeeds()) this.d.alert('intel.feed_stale', `Threat-intel feed ${f.id} is stale`, `No successful sync for over 24 hours${f.error ? ` (${f.error})` : ''}. Matching uses the last data.`, 'MEDIUM', null, 'cortextrace');
    return r;
  }
}

export const hashOf = (s: string) => createHash('sha256').update(s).digest('hex');
export type { Manifest };
