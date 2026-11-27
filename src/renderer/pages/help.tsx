// "What is monitored" (item 58 employee view and item 76 notice): plain-language list of what CorteXtrace reads on this device.
import type { PageProps } from '../App.tsx';
import { Card } from '../ui.tsx';

const ITEMS: [string, string][] = [
  ['Process list', 'Names and command lines of agent processes and what they start. Secrets in command lines are redacted.'],
  ['Network metadata', 'The remote address and port of connections opened by agent processes. Never the contents of traffic.'],
  ['Workspace file changes', 'Paths and sizes of files changed in active agent workspaces. Never file contents.'],
  ['Agent hooks and telemetry (opt-in)', 'Tool calls, commands and prompts reported by agents you connected. Prompts are stored as metadata only by default.'],
];
export function HelpPage(_: PageProps) {
  return (
    <div className="grid" style={{ gap: 14, maxWidth: 760 }}>
      <Card title="What is monitored on this device">
        <ul style={{ margin: 0, paddingLeft: 18 }}>{ITEMS.map(([h, d]) => <li key={h} style={{ margin: '8px 0' }}><strong>{h}.</strong> <span className="dim">{d}</span></li>)}</ul>
        <p className="dim">Everything stays on this device. You can pause monitoring at any time from the sidebar or the tray. Alerts that need your action appear under Incidents.</p>
      </Card>
      <Card title="Need help?"><p className="dim" style={{ margin: 0 }}>Open the Health check to see whether everything works, or export diagnostics from Settings and send them to whoever manages your setup. Keyboard shortcuts: press ? anywhere.</p></Card>
    </div>
  );
}
