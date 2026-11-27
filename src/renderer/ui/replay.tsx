// Session replay player (items 30 and 57): reconstructed from events, never a screen recording. Step list on the
// left, step detail in the centre, mini attack chain on the right; detections marked on the scrubber; gaps shown
// explicitly. Content (prompt text, diffs) comes only through `loadContent` (WS-G builds capture; stubbed here).
import { useEffect, useMemo, useState } from 'react';
import type { ChainEvent } from './chain.ts';
import { AttackChainView } from './chain-view.tsx';
import { SeverityLabel } from './components.tsx';
import { t } from './strings.ts';
import { localTime, waitTime } from './format.ts';
import type { Severity } from '../../core/schema.ts';

export type ReplayEvent = ChainEvent & { summary?: string | null; agent_type?: string };
export const GAP_MS = 5 * 60_000;
const SPEEDS = [1, 2, 4, 8, 16];
const isDetection = (e: ReplayEvent) => e.event_type === 'security_detection' || e.event_type === 'policy_violation';
const isTool = (e: ReplayEvent) => e.event_type === 'tool_call' || e.event_type === 'mcp_call' || e.event_type === 'command_execution';

/** Steps with explicit gap markers (never interpolated). Pure, exported for tests. */
export function replaySteps(events: ReplayEvent[], gapMs = GAP_MS): ({ kind: 'event'; e: ReplayEvent; index: number } | { kind: 'gap'; ms: number })[] {
  const sorted = [...events].sort((a, b) => a.timestamp - b.timestamp);
  const out: ({ kind: 'event'; e: ReplayEvent; index: number } | { kind: 'gap'; ms: number })[] = [];
  sorted.forEach((e, i) => {
    const prev = sorted[i - 1];
    if (prev && e.timestamp - prev.timestamp > gapMs) out.push({ kind: 'gap', ms: e.timestamp - prev.timestamp });
    out.push({ kind: 'event', e, index: i });
  });
  return out;
}

function StepDetail({ e, contentLevel, loadContent }: { e: ReplayEvent; contentLevel: string; loadContent?: (e: ReplayEvent) => Promise<string | null> }) {
  const [content, setContent] = useState<string | null>(null);
  useEffect(() => { setContent(null); if (contentLevel !== 'metadata' && loadContent) void loadContent(e).then(setContent).catch(() => setContent(null)); }, [e, contentLevel, loadContent]);
  const p = e.payload as Record<string, any>;
  const rows: [string, unknown][] = [];
  switch (e.event_type) {
    case 'command_execution': rows.push(['Command', p.command ?? e.summary], ['Exit code', p.exit_code], ['Working directory', p.cwd]); break;
    case 'file_read': case 'file_modified': case 'file_created': case 'file_deleted': rows.push(['Path', p.path], ['Size', p.size != null ? `${p.size} bytes` : null]); break;
    case 'network_connection_metadata': case 'egress_blocked': rows.push(['Destination', p.host ?? p.remote_ip], ['Port', p.port ?? p.remote_port], ['Method', p.method]); break;
    case 'tool_call': case 'tool_result': case 'mcp_call': rows.push(['Tool', p.tool_name ?? p.mcp_tool], ['MCP server', p.mcp_server], ['Arguments (redacted)', p.arguments_summary ?? p.input_summary]); break;
    case 'gate_decision': rows.push(['Decision', p.decision], ['Policy', p.policy_id ?? p.rule_ids], ['Target', p.target]); break;
    case 'approval_requested': case 'approval_granted': case 'approval_denied': rows.push(['Approval', e.event_type.replace('approval_', '')], ['Approver', p.approver], ['Reason', p.reason]); break;
    case 'redaction_applied': rows.push(['Redacted', p.kind ?? p.labels], ['Count', p.count]); break;
    case 'security_detection': case 'policy_violation': rows.push(['Rule', p.rule_name ?? p.rule_id], ['Reason', p.reason], ['Recommended action', p.recommended_action]); break;
    default: rows.push(['Summary', e.summary]);
  }
  return (
    <div className="replay-detail">
      <div className="replay-detail-h"><strong>{e.event_type.replace(/_/g, ' ')}</strong>{e.severity !== 'INFO' && <SeverityLabel s={e.severity as Severity} />}<span className="muted">{localTime(e.timestamp)}</span></div>
      <dl className="kv">{rows.filter(([, v]) => v != null && v !== '').map(([k, v]) => <div key={k} className="kv-pair"><dt>{k}</dt><dd className="mono">{typeof v === 'string' ? v : JSON.stringify(v)}</dd></div>)}</dl>
      {p.diff && contentLevel !== 'metadata' ? <pre className="json diff">{String(p.diff)}</pre> : null}
      {content && <pre className="json">{content}</pre>}
      {contentLevel === 'metadata' && <p className="dim">{t('replay.content_stub')}</p>}
    </div>
  );
}

export function ReplayPlayer({ events, contentLevel = 'metadata', loadContent, onOpenEvent }: { events: ReplayEvent[]; contentLevel?: 'metadata' | 'redacted_content' | 'full_content'; loadContent?: (e: ReplayEvent) => Promise<string | null>; onOpenEvent?: (id: string) => void }) {
  const steps = useMemo(() => replaySteps(events), [events]);
  const evs = useMemo(() => steps.filter((s) => s.kind === 'event').map((s) => (s as { e: ReplayEvent }).e), [steps]);
  const [i, setI] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  useEffect(() => {
    if (!playing) return;
    const h = setInterval(() => setI((x) => { if (x >= evs.length - 1) { setPlaying(false); return x; } return x + 1; }), 800 / speed);
    return () => clearInterval(h);
  }, [playing, speed, evs.length]);
  useEffect(() => { document.querySelector(`[data-step="${i}"]`)?.scrollIntoView({ block: 'nearest' }); }, [i]);
  if (!evs.length) return <div className="state" role="status"><h4>No events recorded for this session.</h4></div>;
  const cur = evs[Math.min(i, evs.length - 1)]!;
  const next = (pred: (e: ReplayEvent) => boolean) => { const j = evs.findIndex((e, k) => k > i && pred(e)); if (j >= 0) setI(j); };
  const dets = evs.map((e, k) => (isDetection(e) ? k : -1)).filter((k) => k >= 0);
  return (
    <div className="replay-player">
      <div className="replay-controls toolbar">
        <button className="btn sm primary" onClick={() => { if (i >= evs.length - 1) setI(0); setPlaying(!playing); }} aria-pressed={playing}>{playing ? t('replay.pause') : t('replay.play')}</button>
        <label className="chip dim">{t('replay.speed')}<select className="input" value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>{SPEEDS.map((s) => <option key={s} value={s}>{s}x</option>)}</select></label>
        <button className="btn sm" onClick={() => next(isTool)}>{t('replay.next_tool')}</button>
        <button className="btn sm" disabled={!dets.length} onClick={() => next(isDetection)}>{t('replay.next_detection')}</button>
        <div className="scrubber">
          <input type="range" min={0} max={evs.length - 1} value={i} aria-label="Replay position" aria-valuetext={`Step ${i + 1} of ${evs.length}, ${cur.event_type.replace(/_/g, ' ')}`} onChange={(e) => { setPlaying(false); setI(Number(e.target.value)); }} />
          <div className="scrub-marks" aria-hidden="true">{dets.map((k) => <span key={k} style={{ left: `${(k / Math.max(1, evs.length - 1)) * 100}%` }} title="Detection" />)}</div>
        </div>
        <span className="muted num">{i + 1} / {evs.length}</span>
      </div>
      <div className="replay-grid">
        <ol className="replay-steps" aria-label="Steps">
          {steps.map((s, k) => s.kind === 'gap'
            ? <li key={`g${k}`} className="replay-gap" role="note">{t('replay.gap', { time: waitTime(s.ms) })}</li>
            : <li key={s.e.event_id} data-step={s.index}><button className={`replay-step ${s.index === i ? 'on' : ''} ${isDetection(s.e) ? 'det' : ''}`} aria-current={s.index === i ? 'step' : undefined} onClick={() => { setPlaying(false); setI(s.index); }}>
              <span className="mono muted">{new Date(s.e.timestamp).toLocaleTimeString()}</span> {s.e.event_type.replace(/_/g, ' ')} <span className="ellipsis dim">{s.e.summary}</span></button></li>)}
        </ol>
        <StepDetail e={cur} contentLevel={contentLevel} loadContent={loadContent} />
        <div className="replay-mini"><AttackChainView events={evs.slice(0, i + 1)} mini height={300} onOpenEvent={onOpenEvent} title="Attack chain so far" /></div>
      </div>
    </div>
  );
}
