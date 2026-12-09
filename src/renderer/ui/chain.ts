// Attack-chain graph model (item 54): builds a time-ordered DAG from events, lays it out left to right in layers,
// collapses repetitive nodes, and finds the critical path from untrusted input or a secret to an egress or destructive
// action. Pure TypeScript (no DOM), shared by the desktop renderer and the web console.
// ponytail: own longest-path layering instead of dagre/ELK (no dependency); good for the few hundred nodes an incident
// has. Crossing minimisation is by first-seen order only; adopt a layered-layout library if graphs grow past ~2000 nodes.

export const NODE_TYPES = ['untrusted_input', 'prompt', 'tool_call', 'command', 'file', 'secret', 'network', 'mcp_server', 'approval', 'detection', 'group'] as const;
export type NodeType = (typeof NODE_TYPES)[number];
export const NODE_LABEL: Record<NodeType, string> = {
  untrusted_input: 'Untrusted input', prompt: 'Prompt', tool_call: 'Tool call', command: 'Command', file: 'File', secret: 'Secret',
  network: 'Network destination', mcp_server: 'MCP server', approval: 'Approval', detection: 'Detection', group: 'Collapsed group',
};
export type EdgeKind = 'then' | 'spawned' | 'read' | 'wrote' | 'sent_to' | 'called' | 'triggered' | 'influenced' | 'asked';

export interface ChainEvent {
  event_id: string; timestamp: number; event_type: string; session_id: string | null; correlation_id?: string | null;
  process_id?: number | null; parent_process_id?: number | null; summary?: string | null; severity: string; risk_score?: number;
  security_labels?: string[]; payload: Record<string, unknown>;
}
export interface ChainNode {
  id: string; type: NodeType; label: string; t: number; severity: string; event_ids: string[];
  /** for group nodes: how many nodes it stands for */
  count?: number;
  layer: number; row: number; critical: boolean;
}
export interface ChainEdge { id: string; source: string; target: string; kind: EdgeKind; back: boolean; critical: boolean }
export interface Chain { nodes: ChainNode[]; edges: ChainEdge[]; collapsed: boolean }

const str = (v: unknown) => (typeof v === 'string' ? v : v == null ? '' : String(v));
const base = (p: string) => p.split(/[\\/]/).filter(Boolean).pop() ?? p;
const DESTRUCTIVE = /\brm\s+-[a-z]*r[a-z]*f|\bgit\s+push\b[^\n]*(--force|-f\b)|\bdd\s+if=|\bmkfs|\bdrop\s+table|\bshred\b|\bdel\s+\/[sq]/i;
const SECRETISH = /(\.env(\.|$)|credentials|id_rsa|id_ed25519|\.pem$|\.key$|secrets?\.(ya?ml|json)|\.npmrc|\.netrc|kubeconfig)/i;
const SEVR = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const maxSev = (a: string, b: string) => (SEVR.indexOf(b) > SEVR.indexOf(a) ? b : a);

/** Builds the graph. Node labels come from already-redacted event fields (summary, path, host); never payload bodies. */
export function buildChain(events: ChainEvent[], opts: { maxNodes?: number; collapseOver?: number } = {}): Chain {
  const evs = [...events].sort((a, b) => a.timestamp - b.timestamp);
  const nodes = new Map<string, Omit<ChainNode, 'layer' | 'row' | 'critical'>>();
  const edges = new Map<string, { source: string; target: string; kind: EdgeKind }>();
  const byCorrelation = new Map<string, string>();
  const byEvent = new Map<string, string>();
  const readFiles = new Map<string, string>(); // path -> node id
  const lastAction = new Map<string, string>(); // session -> last action node
  const untrusted = new Map<string, string>(); // session -> untrusted input node
  const node = (id: string, type: NodeType, label: string, e: ChainEvent) => {
    const n = nodes.get(id);
    if (n) { n.event_ids.push(e.event_id); n.severity = maxSev(n.severity, e.severity); }
    else nodes.set(id, { id, type, label: label.slice(0, 80), t: e.timestamp, severity: e.severity, event_ids: [e.event_id] });
    byEvent.set(e.event_id, id);
    return id;
  };
  const edge = (source: string, target: string, kind: EdgeKind) => { if (source !== target) edges.set(`${source}>${target}>${kind}`, { source, target, kind }); };
  const sess = (e: ChainEvent) => e.session_id ?? '-';
  /** an action in session order: linked to the previous action, to its correlated parent, and to untrusted input seen before */
  const action = (id: string, e: ChainEvent) => {
    const parent = e.correlation_id ? byCorrelation.get(e.correlation_id) : undefined;
    if (parent && parent !== id) edge(parent, id, 'spawned');
    else { const prev = lastAction.get(sess(e)); if (prev) edge(prev, id, 'then'); }
    const u = untrusted.get(sess(e));
    if (u && (e.event_type === 'tool_call' || e.event_type === 'mcp_call' || e.event_type === 'command_execution')) edge(u, id, 'influenced');
    lastAction.set(sess(e), id);
    if (e.correlation_id && !byCorrelation.has(e.correlation_id)) byCorrelation.set(e.correlation_id, id);
  };
  const actor = (e: ChainEvent) => (e.correlation_id && byCorrelation.get(e.correlation_id)) || lastAction.get(sess(e));

  for (const e of evs) {
    const p = e.payload ?? {};
    const labels = e.security_labels ?? [];
    switch (e.event_type) {
      case 'prompt_observed': {
        const id = node(`prompt:${e.event_id}`, labels.some((l) => /untrusted|injection/.test(l)) ? 'untrusted_input' : 'prompt', e.summary || 'Prompt', e);
        action(id, e);
        if (nodes.get(id)!.type === 'untrusted_input') untrusted.set(sess(e), id);
        break;
      }
      case 'tool_call': action(node(`tool:${e.event_id}`, 'tool_call', str(p.tool_name) || e.summary || 'Tool call', e), e); break;
      case 'mcp_call': {
        const id = node(`tool:${e.event_id}`, 'tool_call', `${str(p.mcp_tool || p.tool_name) || 'tool'}`, e);
        action(id, e);
        if (p.mcp_server) edge(id, node(`mcp:${str(p.mcp_server)}`, 'mcp_server', str(p.mcp_server), e), 'called');
        break;
      }
      case 'command_execution': {
        const cmd = e.summary || str(p.command) || 'command';
        const id = node(`cmd:${e.event_id}`, 'command', cmd, e);
        action(id, e);
        // data flow: a command that names a file read earlier and reaches out to a host sends that file
        const host = /https?:\/\/([a-z0-9.-]+)/i.exec(cmd)?.[1];
        if (host) {
          const net = node(`net:${host.toLowerCase()}`, 'network', host.toLowerCase(), e);
          edge(id, net, 'sent_to');
          for (const [path, fid] of readFiles) if (cmd.includes(path) || cmd.includes(base(path))) edge(fid, net, 'sent_to');
        }
        break;
      }
      case 'file_read': case 'file_modified': case 'file_created': case 'file_deleted': {
        const path = str(p.path);
        if (!path) break;
        const secret = SECRETISH.test(path) || labels.some((l) => /credential|secret/.test(l));
        const id = node(`file:${path}`, secret ? 'secret' : 'file', base(path), e);
        const by = actor(e);
        if (e.event_type === 'file_read') { readFiles.set(path, id); if (by) edge(by, id, 'read'); }
        else if (by) edge(by, id, 'wrote');
        break;
      }
      case 'secret_requested': case 'secret_issued': {
        const id = node(`secret:${str(p.ref_id || p.path || e.event_id)}`, 'secret', str(p.path || p.ref_id) || 'secret', e);
        const by = actor(e);
        if (by) edge(id, by, 'read');
        break;
      }
      case 'network_connection_metadata': case 'egress_blocked': {
        const host = str(p.host || p.remote_ip || p.url);
        if (!host) break;
        const id = node(`net:${host.toLowerCase()}`, 'network', host.toLowerCase(), e);
        const by = actor(e);
        if (by) edge(by, id, 'sent_to');
        break;
      }
      case 'approval_requested': case 'approval_granted': case 'approval_denied': case 'gate_decision': {
        const key = str(p.approval_id || p.decision_id || e.correlation_id || e.event_id);
        const id = node(`approval:${key}`, 'approval', e.summary || e.event_type.replace('_', ' '), e);
        const by = actor(e);
        if (by) edge(by, id, 'asked');
        break;
      }
      case 'security_detection': case 'policy_violation': {
        const rule = str(p.rule_name || p.rule_id) || 'Detection';
        const id = node(`det:${str(p.rule_id)}:${sess(e)}`, 'detection', rule, e);
        const related = [str(p.event_id), ...((p.related_event_ids as string[] | undefined) ?? [])].map((x) => byEvent.get(x)).filter(Boolean) as string[];
        const by = related.length ? related : [actor(e)].filter(Boolean) as string[];
        for (const r of by) edge(r, id, 'triggered');
        if (/injection/i.test(`${str(p.rule_id)} ${rule}`)) untrusted.set(sess(e), id);
        break;
      }
    }
  }
  let list = [...nodes.values()];
  let edgeList = [...edges.values()];
  let collapsed = false;
  // collapse repetitive leaves: more than `collapseOver` file nodes hanging off one action become "38 file reads"
  const over = opts.collapseOver ?? 8;
  const leafKinds = new Set<NodeType>(['file']);
  const outBy = new Map<string, { target: string; kind: EdgeKind }[]>();
  for (const e of edgeList) (outBy.get(e.source) ?? outBy.set(e.source, []).get(e.source)!).push(e);
  const inDeg = new Map<string, number>();
  for (const e of edgeList) inDeg.set(e.target, (inDeg.get(e.target) ?? 0) + 1);
  const outDeg = new Map<string, number>();
  for (const e of edgeList) outDeg.set(e.source, (outDeg.get(e.source) ?? 0) + 1);
  const drop = new Set<string>();
  for (const [src, outs] of outBy) {
    for (const kind of ['read', 'wrote'] as EdgeKind[]) {
      const leaves = outs.filter((o) => o.kind === kind && leafKinds.has(nodes.get(o.target)!.type) && inDeg.get(o.target) === 1 && !outDeg.get(o.target));
      if (leaves.length <= over) continue;
      const gid = `group:${src}:${kind}`;
      const first = nodes.get(leaves[0]!.target)!;
      list.push({ id: gid, type: 'group', label: `${leaves.length} file ${kind === 'read' ? 'reads' : 'writes'}`, t: first.t, severity: leaves.reduce((s, l) => maxSev(s, nodes.get(l.target)!.severity), 'INFO'), event_ids: leaves.flatMap((l) => nodes.get(l.target)!.event_ids), count: leaves.length });
      edgeList.push({ source: src, target: gid, kind });
      for (const l of leaves) drop.add(l.target);
    }
  }
  if (drop.size) { list = list.filter((n) => !drop.has(n.id)); edgeList = edgeList.filter((e) => !drop.has(e.target)); }
  // very large graphs start collapsed by type (item 54 UI states)
  if (list.length > (opts.maxNodes ?? 500)) { ({ nodes: list, edges: edgeList } = collapseByType(list, edgeList)); collapsed = true; }
  return { ...layout(list, edgeList), collapsed };
}

function collapseByType(list: Omit<ChainNode, 'layer' | 'row' | 'critical'>[], edgeList: { source: string; target: string; kind: EdgeKind }[]) {
  const of = new Map(list.map((n) => [n.id, `type:${n.type}`]));
  const groups = new Map<string, Omit<ChainNode, 'layer' | 'row' | 'critical'>>();
  for (const n of list) {
    const g = groups.get(of.get(n.id)!);
    if (g) { g.count = (g.count ?? 1) + 1; g.t = Math.min(g.t, n.t); g.severity = maxSev(g.severity, n.severity); g.event_ids.push(...n.event_ids); }
    else groups.set(of.get(n.id)!, { id: of.get(n.id)!, type: n.type, label: NODE_LABEL[n.type], t: n.t, severity: n.severity, event_ids: [...n.event_ids], count: 1 });
  }
  for (const g of groups.values()) g.label = `${g.count} × ${NODE_LABEL[g.type]}`;
  const e = new Map<string, { source: string; target: string; kind: EdgeKind }>();
  for (const x of edgeList) { const s = of.get(x.source)!, t = of.get(x.target)!; if (s !== t) e.set(`${s}>${t}>${x.kind}`, { source: s, target: t, kind: x.kind }); }
  return { nodes: [...groups.values()], edges: [...e.values()] };
}

const SOURCE_TYPES = new Set<NodeType>(['untrusted_input', 'secret']);
const isSink = (n: Omit<ChainNode, 'layer' | 'row' | 'critical'>) => n.type === 'network' || (n.type === 'command' && DESTRUCTIVE.test(n.label));

/** Longest-path layering over forward (time-ordered) edges; edges against time are back-edges (cycles, loop marker). */
function layout(list: Omit<ChainNode, 'layer' | 'row' | 'critical'>[], edgeList: { source: string; target: string; kind: EdgeKind }[]): Omit<Chain, 'collapsed'> {
  const order = [...list].sort((a, b) => a.t - b.t || a.id.localeCompare(b.id));
  const idx = new Map(order.map((n, i) => [n.id, i]));
  const isBack = (e: { source: string; target: string }) => idx.get(e.source)! >= idx.get(e.target)!;
  const layer = new Map<string, number>(order.map((n) => [n.id, 0]));
  const incoming = new Map<string, string[]>();
  for (const e of edgeList) if (!isBack(e)) (incoming.get(e.target) ?? incoming.set(e.target, []).get(e.target)!).push(e.source);
  for (const n of order) for (const s of incoming.get(n.id) ?? []) layer.set(n.id, Math.max(layer.get(n.id)!, layer.get(s)! + 1));
  const rows = new Map<number, number>();
  const nodes: ChainNode[] = order.map((n) => {
    const l = layer.get(n.id)!;
    const row = rows.get(l) ?? 0;
    rows.set(l, row + 1);
    return { ...n, layer: l, row, critical: false };
  });
  const edges: ChainEdge[] = edgeList.map((e) => ({ id: `${e.source}>${e.target}>${e.kind}`, ...e, back: isBack(e), critical: false }));
  const crit = pathBetween(nodes, edges, nodes.filter((n) => SOURCE_TYPES.has(n.type)).map((n) => n.id), nodes.filter(isSink).map((n) => n.id));
  for (const n of nodes) n.critical = crit.nodes.has(n.id);
  for (const e of edges) e.critical = crit.edges.has(e.id);
  return { nodes, edges };
}

/** Every node and forward edge on some path from one of `from` to one of `to` (used for the critical path and "highlight path"). */
/** Longest prefix of `text` (with an ellipsis when cut) whose measured width fits `maxPx`. Measured, not counted: glyph widths vary by font and theme. */
export function fitLabel(text: string, maxPx: number, measure: (s: string) => number): string {
  if (measure(text) <= maxPx) return text;
  let lo = 0, hi = text.length - 1; // longest n with measure(prefix(n) + '…') <= maxPx
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (measure(`${text.slice(0, mid).trimEnd()}…`) <= maxPx) lo = mid; else hi = mid - 1; }
  return `${text.slice(0, lo).trimEnd()}…`;
}

export function pathBetween(nodes: { id: string }[], edges: ChainEdge[], from: string[], to: string[]): { nodes: Set<string>; edges: Set<string> } {
  const fwd = edges.filter((e) => !e.back);
  const reach = (start: string[], next: (id: string) => string[]) => {
    const seen = new Set(start);
    const q = [...start];
    while (q.length) for (const n of next(q.shift()!)) if (!seen.has(n)) { seen.add(n); q.push(n); }
    return seen;
  };
  const out = (id: string) => fwd.filter((e) => e.source === id).map((e) => e.target);
  const inn = (id: string) => fwd.filter((e) => e.target === id).map((e) => e.source);
  const a = reach(from, out), b = reach(to, inn);
  const onPath = new Set(nodes.map((n) => n.id).filter((id) => a.has(id) && b.has(id)));
  if (![...onPath].some((id) => to.includes(id)) || ![...onPath].some((id) => from.includes(id))) return { nodes: new Set(), edges: new Set() };
  return { nodes: onPath, edges: new Set(fwd.filter((e) => onPath.has(e.source) && onPath.has(e.target)).map((e) => e.id)) };
}

/** Nodes visible at a point of the time slider (the chain builds step by step). */
export const visibleAt = (c: Chain, t: number) => {
  const nodes = c.nodes.filter((n) => n.t <= t);
  const ids = new Set(nodes.map((n) => n.id));
  return { nodes, edges: c.edges.filter((e) => ids.has(e.source) && ids.has(e.target)) };
};

/** Keyboard navigation: arrow keys move along layers (left/right) and rows (up/down). */
export function neighbour(c: { nodes: ChainNode[] }, from: string | null, key: 'ArrowLeft' | 'ArrowRight' | 'ArrowUp' | 'ArrowDown' | 'Home' | 'End'): string | null {
  const sorted = [...c.nodes].sort((a, b) => a.layer - b.layer || a.row - b.row);
  if (!sorted.length) return null;
  const cur = sorted.find((n) => n.id === from);
  if (key === 'End') return sorted[sorted.length - 1]!.id;
  if (!cur || key === 'Home') return sorted[0]!.id;
  if (key === 'ArrowUp' || key === 'ArrowDown') {
    const same = sorted.filter((n) => n.layer === cur.layer);
    const i = same.indexOf(cur) + (key === 'ArrowDown' ? 1 : -1);
    return (same[Math.max(0, Math.min(same.length - 1, i))] ?? cur).id;
  }
  const layers = [...new Set(sorted.map((n) => n.layer))];
  const li = layers.indexOf(cur.layer) + (key === 'ArrowRight' ? 1 : -1);
  const target = layers[li];
  if (target == null) return cur.id;
  const cand = sorted.filter((n) => n.layer === target);
  return (cand[Math.min(cur.row, cand.length - 1)] ?? cur).id;
}

/** Screen-reader label for a node: type, label, severity, and how it connects. */
export function nodeLabel(c: { nodes: ChainNode[]; edges: ChainEdge[] }, id: string): string {
  const n = c.nodes.find((x) => x.id === id);
  if (!n) return '';
  const by = new Map(c.nodes.map((x) => [x.id, x]));
  const ins = c.edges.filter((e) => e.target === id).map((e) => `${e.kind.replace('_', ' ')} from ${by.get(e.source)?.label}`);
  const outs = c.edges.filter((e) => e.source === id).map((e) => `${e.kind.replace('_', ' ')} ${by.get(e.target)?.label}`);
  return [`${NODE_LABEL[n.type]}: ${n.label}`, n.severity !== 'INFO' ? `severity ${n.severity.toLowerCase()}` : null, n.critical ? 'on the critical path' : null, ins.length ? ins.join(', ') : null, outs.length ? outs.join(', ') : null].filter(Boolean).join('. ');
}

export type ReplayEvent = ChainEvent & { summary?: string | null; agent_type?: string };
export const GAP_MS = 5 * 60_000;
type Step = { kind: 'event'; e: ReplayEvent; index: number } | { kind: 'gap'; ms: number };

/** Replay steps with explicit gap markers (never interpolated). */
export function replaySteps(events: ReplayEvent[], gapMs = GAP_MS): Step[] {
  const sorted = [...events].sort((a, b) => a.timestamp - b.timestamp);
  const out: Step[] = [];
  sorted.forEach((e, i) => {
    const prev = sorted[i - 1];
    if (prev && e.timestamp - prev.timestamp > gapMs) out.push({ kind: 'gap', ms: e.timestamp - prev.timestamp });
    out.push({ kind: 'event', e, index: i });
  });
  return out;
}
