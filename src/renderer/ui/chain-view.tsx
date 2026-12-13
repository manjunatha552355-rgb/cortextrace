// Attack-chain graph view (item 54): left-to-right DAG, distinct node shapes, labelled edges, critical path in red,
// path highlighting, collapse and expand, time slider, SVG and PNG export, keyboard navigation with screen-reader labels.
import { useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import { buildChain, fitLabel, visibleAt, neighbour, nodeLabel, pathBetween, NODE_LABEL, type ChainEvent, type ChainNode, type NodeType } from './chain.ts';
import { SEVERITY } from './tokens.ts';
import { t } from './strings.ts';
import { saveFile, stamp } from './download.ts';
import { localTime } from './format.ts';

const W = 168, H = 42, GX = 240, GY = 66, PAD = 24;

function shape(type: NodeType, w: number, h: number): string {
  switch (type) {
    case 'prompt': case 'untrusted_input': return `M10 0H${w}L${w - 10} ${h}H0Z`;
    case 'command': return `M0 0H${w}V${h}H0Z`;
    case 'file': return `M0 0H${w - 12}L${w} 12V${h}H0Z`;
    case 'network': return `M${h / 2} 0H${w - h / 2}A${h / 2} ${h / 2} 0 0 1 ${w - h / 2} ${h}H${h / 2}A${h / 2} ${h / 2} 0 0 1 ${h / 2} 0Z`;
    case 'approval': return `M14 0H${w - 14}L${w} ${h / 2}L${w - 14} ${h}H14L0 ${h / 2}Z`;
    case 'detection': return `M10 0H${w - 10}L${w} 10V${h - 10}L${w - 10} ${h}H10L0 ${h - 10}V10Z`;
    case 'mcp_server': return `M0 6Q${w / 2} -6 ${w} 6V${h - 6}Q${w / 2} ${h + 6} 0 ${h - 6}Z`;
    case 'secret': return `M0 0H${w}V${h}H0Z M4 4H${w - 4}V${h - 4}H4Z`;
    case 'group': return `M6 -6H${w + 6}V${h - 6}M0 0H${w}V${h}H0Z`;
    case 'tool_call': default: return `M12 0H${w - 12}Q${w} 0 ${w} 12V${h - 12}Q${w} ${h} ${w - 12} ${h}H12Q0 ${h} 0 ${h - 12}V12Q0 0 12 0Z`;
  }
}
/** Text widths in the node box, measured with the theme's fonts (see .chain-type and .chain-label in evidence.css). */
const TEXT_X = 28, TEXT_MAX = W - TEXT_X - 10;
let ctx2d: CanvasRenderingContext2D | null = null;
function measurer(cls: 'type' | 'label'): (s: string) => number {
  ctx2d ??= document.createElement('canvas').getContext('2d');
  const cs = getComputedStyle(document.documentElement);
  const font = cls === 'type' ? `600 9.5px ${cs.getPropertyValue('--font') || 'system-ui'}` : `12px ${cs.getPropertyValue('--mono') || 'monospace'}`;
  return (s) => {
    if (!ctx2d) return s.length * 8; // no canvas: a wide per-character estimate keeps the text inside
    ctx2d.font = font;
    return cls === 'type' ? ctx2d.measureText(s.toUpperCase()).width + s.length * 9.5 * 0.04 : ctx2d.measureText(s).width;
  };
}
const GLYPH: Record<NodeType, string> = { untrusted_input: '!', prompt: '¶', tool_call: 'T', command: '$', file: 'F', secret: 'K', network: '@', mcp_server: 'M', approval: '?', detection: '⚑', group: '≡' };

export function AttackChainView({ events, onOpenEvent, height = 420, mini = false, title }: { events: ChainEvent[]; onOpenEvent?: (eventId: string) => void; height?: number; mini?: boolean; title?: string }) {
  const [expanded, setExpanded] = useState(false);
  const chain = useMemo(() => buildChain(events, expanded ? { maxNodes: Infinity, collapseOver: Infinity } : {}), [events, expanded]);
  const tMin = chain.nodes.length ? Math.min(...chain.nodes.map((n) => n.t)) : 0;
  const tMax = chain.nodes.length ? Math.max(...chain.nodes.map((n) => n.t)) : 0;
  const [cursor, setCursor] = useState<number | null>(null);
  const [focus, setFocus] = useState<string | null>(null);
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const svgRef = useRef<SVGSVGElement>(null);
  const shown = cursor == null ? chain : visibleAt(chain, cursor);
  const hl = useMemo(() => (from && to ? pathBetween(chain.nodes, chain.edges, [from], [to]) : null), [chain, from, to]);
  const pos = new Map(chain.nodes.map((n) => [n.id, { x: PAD + n.layer * GX, y: PAD + n.row * GY }]));
  const width = PAD * 2 + (Math.max(0, ...chain.nodes.map((n) => n.layer)) + 1) * GX;
  const svgH = PAD * 2 + (Math.max(0, ...chain.nodes.map((n) => n.row)) + 1) * GY;
  const sel = chain.nodes.find((n) => n.id === focus) ?? null;
  const fit = useMemo(() => ({ type: measurer('type'), label: measurer('label') }), []);

  if (!chain.nodes.length) return <div className="state" role="status"><p className="state-title">{t('chain.empty')}</p></div>;
  const key = (e: ReactKeyboardEvent) => {
    if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].includes(e.key)) {
      e.preventDefault();
      const n = neighbour(shown, focus, e.key as 'ArrowLeft');
      setFocus(n);
      (svgRef.current?.querySelector(`[data-node="${CSS.escape(n ?? '')}"]`) as SVGGElement | null)?.focus();
    } else if (e.key === 'Enter' && sel) onOpenEvent?.(sel.event_ids[0]!);
  };
  const exportSvg = () => {
    const svg = svgRef.current;
    if (!svg) return '';
    const clone = svg.cloneNode(true) as SVGSVGElement;
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    // inline the computed theme colours so the file renders outside the app
    const cs = getComputedStyle(document.documentElement);
    const vars = ['--text', '--text-2', '--surface', '--surface-2', '--border-strong', '--grid', '--sev-critical', '--sev-high', '--sev-medium', '--sev-low', '--sev-info', '--accent'];
    clone.setAttribute('style', vars.map((v) => `${v}:${cs.getPropertyValue(v)}`).join(';') + `;background:${cs.getPropertyValue('--surface')};font-family:system-ui,sans-serif`);
    return new XMLSerializer().serializeToString(clone);
  };
  const png = async () => {
    const svgText = exportSvg();
    const img = new Image();
    const url = URL.createObjectURL(new Blob([svgText], { type: 'image/svg+xml' }));
    await new Promise<void>((res, rej) => { img.onload = () => res(); img.onerror = () => rej(new Error('image')); img.src = url; });
    const canvas = document.createElement('canvas');
    canvas.width = width * 2; canvas.height = svgH * 2;
    const ctx = canvas.getContext('2d')!;
    ctx.scale(2, 2);
    ctx.drawImage(img, 0, 0);
    URL.revokeObjectURL(url);
    const blob = await new Promise<Blob | null>((r) => canvas.toBlob(r, 'image/png'));
    if (blob) await saveFile(`attack-chain-${stamp()}.png`, new Uint8Array(await blob.arrayBuffer()), 'image/png');
  };
  const types = [...new Set(chain.nodes.map((n) => n.type))];
  const stroke = (n: ChainNode) => (hl?.nodes.has(n.id) ? 'var(--accent)' : n.critical ? 'var(--sev-critical)' : n.severity !== 'INFO' ? SEVERITY[n.severity as 'HIGH']?.color ?? 'var(--border-strong)' : 'var(--border-strong)');
  return (
    <div className={`chain ${mini ? 'mini' : ''}`}>
      {!mini && (
        <div className="toolbar chain-tools">
          {chain.collapsed && <span className="banner" style={{ margin: 0 }}>{t('chain.collapsed')}</span>}
          {(chain.collapsed || chain.nodes.some((n) => n.type === 'group')) && <button className="btn sm" onClick={() => setExpanded(true)}>{t('chain.expand')}</button>}
          <label className="chip dim">{t('chain.path_from')}
            <select className="input" value={from} onChange={(e) => setFrom(e.target.value)}><option value="">—</option>{chain.nodes.map((n) => <option key={n.id} value={n.id}>{NODE_LABEL[n.type]}: {n.label}</option>)}</select></label>
          <label className="chip dim">{t('chain.path_to')}
            <select className="input" value={to} onChange={(e) => setTo(e.target.value)}><option value="">—</option>{chain.nodes.map((n) => <option key={n.id} value={n.id}>{NODE_LABEL[n.type]}: {n.label}</option>)}</select></label>
          <div className="grow" />
          <button className="btn sm" onClick={() => void saveFile(`attack-chain-${stamp()}.svg`, exportSvg(), 'image/svg+xml')}>{t('chain.export_svg')}</button>
          <button className="btn sm" onClick={() => void png()}>{t('chain.export_png')}</button>
        </div>
      )}
      {!mini && tMax > tMin && (
        <div className="replay" style={{ marginBottom: 8 }}>
          <input type="range" min={tMin} max={tMax} value={cursor ?? tMax} aria-label={t('chain.slider')} aria-valuetext={localTime(cursor ?? tMax)} onChange={(e) => setCursor(Number(e.target.value) >= tMax ? null : Number(e.target.value))} />
          <span className="muted num">{shown.nodes.length} / {chain.nodes.length}</span>
        </div>
      )}
      <div className="chain-canvas" style={{ height }} onKeyDown={key}>
        <svg ref={svgRef} width={width} height={svgH} role="group" aria-label={title ?? t('chain.title')}>
          <defs>
            <marker id="arr" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L8 4L0 8Z" fill="var(--text-2)" /></marker>
            <marker id="arr-c" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L8 4L0 8Z" fill="var(--sev-critical)" /></marker>
          </defs>
          {shown.edges.map((e) => {
            const a = pos.get(e.source)!, b = pos.get(e.target)!;
            const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2;
            const d = e.back ? `M${a.x + W / 2} ${a.y}C${a.x + W / 2} ${a.y - 40} ${b.x + W / 2} ${b.y - 40} ${b.x + W / 2} ${b.y}` : `M${x1} ${y1}C${x1 + 40} ${y1} ${x2 - 40} ${y2} ${x2} ${y2}`;
            const on = hl ? hl.edges.has(e.id) : e.critical;
            // forward label ends just before its arrival point: edges fanning out of one node share their start but their ends are apart; the 72 px gap (GX - W) fits the longest kind
            const lx = e.back ? (a.x + b.x + W) / 2 : x2 - 8, ly = e.back ? Math.min(a.y, b.y) - 32 : y2 - 6;
            return (
              <g key={e.id} className="chain-edge" aria-hidden="true">
                <path d={d} fill="none" stroke={on ? (hl ? 'var(--accent)' : 'var(--sev-critical)') : 'var(--text-2)'} strokeOpacity={on ? 1 : 0.55} strokeWidth={on ? 2.4 : 1.2} strokeDasharray={e.back ? '4 3' : undefined} markerEnd={on && !hl ? 'url(#arr-c)' : 'url(#arr)'} />
                {!mini && <text x={lx} y={ly} className="chain-elabel" textAnchor={e.back ? 'middle' : 'end'}>{e.back ? '↺ ' : ''}{e.kind.replace('_', ' ')}</text>}
              </g>
            );
          })}
          {shown.nodes.map((n) => {
            const p = pos.get(n.id)!;
            return (
              <g key={n.id} data-node={n.id} transform={`translate(${p.x} ${p.y})`} role="button" tabIndex={n.id === (focus ?? shown.nodes[0]?.id) ? 0 : -1} aria-label={nodeLabel(chain, n.id)}
                className={`chain-node ${n.id === focus ? 'focus' : ''}`} onClick={() => setFocus(n.id)} onDoubleClick={() => onOpenEvent?.(n.event_ids[0]!)} onFocus={() => setFocus(n.id)}>
                <path d={shape(n.type, W, H)} fill="var(--surface)" fillRule="evenodd" stroke={stroke(n)} strokeWidth={n.critical || hl?.nodes.has(n.id) ? 2.4 : 1.3} strokeDasharray={n.type === 'untrusted_input' ? '5 3' : undefined} />
                <text x="12" y={H / 2 + 4} className="chain-glyph" aria-hidden="true">{GLYPH[n.type]}</text>
                <text x={TEXT_X} y={H / 2 - 3} className="chain-type" aria-hidden="true">{fitLabel(NODE_LABEL[n.type], TEXT_MAX, fit.type)}</text>
                <title>{n.label}</title>
                <text x={TEXT_X} y={H / 2 + 11} className="chain-label" aria-hidden="true">{fitLabel(n.label, TEXT_MAX, fit.label)}</text>
              </g>
            );
          })}
        </svg>
      </div>
      {!mini && (
        <div className="chain-foot">
          <div className="legend" aria-label={t('chain.legend')}>{types.map((ty) => <span key={ty} className="chip"><span className="chain-glyph-l" aria-hidden="true">{GLYPH[ty]}</span>{NODE_LABEL[ty]}</span>)}<span className="chip"><span className="swatch" style={{ background: 'var(--sev-critical)' }} />{t('chain.critical')}</span></div>
          {sel && (
            <div className="chain-detail" role="region" aria-label={sel.label}>
              <strong>{NODE_LABEL[sel.type]}</strong> <span className="mono">{sel.label}</span> · {localTime(sel.t)}{sel.count ? ` · ${t('chain.items', { n: sel.count })}` : ''} · {sel.event_ids.length === 1 ? t('chain.event') : t('chain.events', { n: sel.event_ids.length })}
              {onOpenEvent && <button className="btn sm" style={{ marginLeft: 8 }} onClick={() => onOpenEvent(sel.event_ids[0]!)}>{t('chain.open_event')}</button>}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
