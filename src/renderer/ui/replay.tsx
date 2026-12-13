// Session replay player (items 30 and 57): reconstructed from events, never a screen recording. Step list on the
// left, step detail in the centre, mini attack chain on the right; detections marked on the scrubber; gaps shown
// explicitly. Content (prompt text, diffs) comes only through `loadContent` (WS-G builds capture; stubbed here).
import { useEffect, useMemo, useState } from 'react';
import { replaySteps, GAP_MS, type ReplayEvent } from './chain.ts';
import { AttackChainView } from './chain-view.tsx';
import { SeverityLabel } from './components.tsx';
import { t } from './strings.ts';
import { localTime, waitTime } from './format.ts';
import type { Severity } from '../../core/schema.ts';

export type { ReplayEvent };
export { replaySteps, GAP_MS };
const SPEEDS = [1, 2, 4, 8, 16];
const isDetection = (e: ReplayEvent) => e.event_type === 'security_detection' || e.event_type === 'policy_violation';
const isTool = (e: ReplayEvent) => e.event_type === 'tool_call' || e.event_type === 'mcp_call' || e.event_type === 'command_execution';

function StepDetail({ e, contentLevel, loadContent }: { e: ReplayEvent; contentLevel: string; loadContent?: (e: ReplayEvent) => Promise<string | null> }) {
  const [content, setContent] = useState<string | null>(null);
  useEffect(() => { setContent(null); if (contentLevel !== 'metadata' && loadContent) void loadContent(e).then(setContent).catch(() => setContent(null)); }, [e, contentLevel, loadContent]);
  const p = e.payload as Record<string, any>;
  const rows: [string, unknown][] = [];
  switch (e.event_type) {
    case 'command_execution': rows.push([t('replay.f.command'), p.command ?? e.summary], [t('replay.f.exit'), p.exit_code], [t('replay.f.cwd'), p.cwd]); break;
    case 'file_read': case 'file_modified': case 'file_created': case 'file_deleted': rows.push([t('replay.f.path'), p.path], [t('replay.f.size'), p.size != null ? t('replay.bytes', { n: p.size }) : null]); break;
    case 'network_connection_metadata': case 'egress_blocked': rows.push([t('replay.f.dest'), p.host ?? p.remote_ip], [t('replay.f.port'), p.port ?? p.remote_port], [t('replay.f.method'), p.method]); break;
    case 'tool_call': case 'tool_result': case 'mcp_call': rows.push([t('replay.f.tool'), p.tool_name ?? p.mcp_tool], [t('replay.f.mcp'), p.mcp_server], [t('replay.f.args'), p.arguments_summary ?? p.input_summary]); break;
    case 'gate_decision': rows.push([t('replay.f.decision'), p.decision], [t('replay.f.policy'), p.policy_id ?? p.rule_ids], [t('replay.f.target'), p.target]); break;
    case 'approval_requested': case 'approval_granted': case 'approval_denied': rows.push([t('replay.f.approval'), e.event_type.replace('approval_', '')], [t('replay.f.approver'), p.approver], [t('gate.reason'), p.reason]); break;
    case 'redaction_applied': rows.push([t('replay.f.redacted'), p.kind ?? p.labels], [t('replay.f.count'), p.count]); break;
    case 'security_detection': case 'policy_violation': rows.push([t('replay.f.rule'), p.rule_name ?? p.rule_id], [t('gate.reason'), p.reason], [t('replay.f.recommended'), p.recommended_action]); break;
    default: rows.push([t('replay.f.summary'), e.summary]);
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
  if (!evs.length) return <div className="state" role="status"><p className="state-title">{t('replay.empty')}</p></div>;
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
          <input type="range" min={0} max={evs.length - 1} value={i} aria-label={t('replay.position')} aria-valuetext={t('replay.step_of', { n: i + 1, total: evs.length, type: cur.event_type.replace(/_/g, ' ') })} onChange={(e) => { setPlaying(false); setI(Number(e.target.value)); }} />
          <div className="scrub-marks" aria-hidden="true">{dets.map((k) => <span key={k} style={{ left: `${(k / Math.max(1, evs.length - 1)) * 100}%` }} title={t('replay.detection')} />)}</div>
        </div>
        <span className="muted num">{i + 1} / {evs.length}</span>
      </div>
      <div className="replay-grid">
        <ol className="replay-steps" aria-label={t('replay.steps')}>
          {steps.map((s, k) => s.kind === 'gap'
            ? <li key={`g${k}`} className="replay-gap" role="note">{t('replay.gap', { time: waitTime(s.ms) })}</li>
            : <li key={s.e.event_id} data-step={s.index}><button className={`replay-step ${s.index === i ? 'on' : ''} ${isDetection(s.e) ? 'det' : ''}`} aria-current={s.index === i ? 'step' : undefined} onClick={() => { setPlaying(false); setI(s.index); }}>
              <span className="mono muted">{new Date(s.e.timestamp).toLocaleTimeString()}</span> {s.e.event_type.replace(/_/g, ' ')} <span className="ellipsis dim">{s.e.summary}</span></button></li>)}
        </ol>
        <StepDetail e={cur} contentLevel={contentLevel} loadContent={loadContent} />
        <div className="replay-mini"><AttackChainView events={evs.slice(0, i + 1)} mini height={300} onOpenEvent={onOpenEvent} title={t('replay.chain')} /></div>
      </div>
    </div>
  );
}
