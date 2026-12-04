// Health check model (item 60): turns what the engine reports into checklist items, each with a state (text plus
// icon, never colour alone) and a fix: a target page or exact instructions. Pure TypeScript.

export type HealthState = 'ok' | 'warn' | 'fail' | 'info';
export interface HealthItem { id: string; label: string; state: HealthState; detail: string; fix?: { label: string; target: string; params?: Record<string, string> } | { label: string; instructions: string } }

export interface HealthInput {
  paused: boolean;
  database: { ok: boolean; detail?: string | null };
  disk_free_mb: number | null;
  collectors: { name: string; state: string; last_error?: string | null }[];
  /** OS collectors are off in ingest-only mode */
  collectors_enabled: boolean;
  integrations: { label: string; kind: string; installed: boolean }[];
  egress: { mode: string; listening: boolean } | null;
  gate_mode: string;
  /** null when this device is not enrolled in a fleet (personal mode) */
  fleet: { connected: boolean; last_sync_at: number | null; bundle_current: boolean } | null;
  config_error?: string | null;
}

export const DISK_WARN_MB = 1024, DISK_FAIL_MB = 200;

export function healthItems(i: HealthInput): HealthItem[] {
  const out: HealthItem[] = [];
  const add = (id: string, label: string, state: HealthState, detail: string, fix?: HealthItem['fix']) => out.push({ id, label, state, detail, ...(fix ? { fix } : {}) });
  add('engine', 'Engine running', i.paused ? 'warn' : 'ok', i.paused ? 'Monitoring is paused: events are being discarded.' : 'Monitoring is active.', i.paused ? { label: 'Resume monitoring', target: 'settings', params: { tab: 'general' } } : undefined);
  add('database', 'Database', i.database.ok ? 'ok' : 'fail', i.database.ok ? 'Integrity check passed.' : `Integrity problem: ${i.database.detail ?? 'unknown'}. A fresh database is in use.`, i.database.ok ? undefined : { label: 'Open maintenance', target: 'settings', params: { tab: 'data' } });
  if (!i.collectors_enabled) add('collectors', 'Collectors healthy', 'info', 'OS collectors are off (ingest-only mode).');
  else {
    const bad = i.collectors.filter((c) => c.state === 'degraded' || c.state === 'failed');
    add('collectors', 'Collectors healthy', bad.length ? 'warn' : 'ok', bad.length ? `${bad.map((c) => c.name).join(', ')} degraded${bad[0]?.last_error ? `: ${bad[0].last_error}` : ''}.` : `${i.collectors.length} collectors running.`, bad.length ? { label: 'Open system health', target: 'health' } : undefined);
  }
  const hooks = i.integrations.filter((x) => x.kind === 'hooks');
  const missing = hooks.filter((x) => !x.installed);
  add('hooks', 'Hooks installed per agent', !hooks.length ? 'info' : missing.length ? 'warn' : 'ok',
    !hooks.length ? 'No agents with hooks were found on this device.' : missing.length ? `Not connected: ${missing.map((x) => x.label).join(', ')}. Without hooks the gate cannot see their tool calls.` : `${hooks.length} of ${hooks.length} connected.`,
    missing.length ? { label: 'Connect hooks', target: 'settings', params: { tab: 'integrations' } } : undefined);
  add('mcp_shim', 'MCP shim active', 'info', 'The MCP shim is part of the broker (WS-B). Start your agent through it, then reload this page.', { label: 'How to enable', instructions: 'Set the MCP server command of your agent to "cortextrace mcp-shim -- <original command>".' });
  add('egress', 'Egress proxy in use', !i.egress ? 'info' : !i.egress.listening ? 'fail' : i.egress.mode === 'learn' ? 'warn' : 'ok',
    !i.egress ? 'The egress proxy is not available.' : !i.egress.listening ? 'The proxy is not listening, so agent traffic is not controlled.' : i.egress.mode === 'learn' ? 'Learning: destinations are recorded but nothing is blocked yet.' : 'Enforcing the allowlist.',
    i.egress && (!i.egress.listening || i.egress.mode === 'learn') ? { label: 'Open egress control', target: 'network-control' } : undefined);
  add('gate', 'Gate mode', i.gate_mode === 'observe' ? 'warn' : 'ok', i.gate_mode === 'observe' ? 'The gate only observes: risky actions are never held.' : 'Risky actions are held for approval.', i.gate_mode === 'observe' ? { label: 'Turn on', target: 'settings', params: { tab: 'gate' } } : undefined);
  add('sensor', 'Endpoint sensor status', 'info', 'The privileged sensor is off. It needs an admin to enable privileged mode (managed devices only).');
  add('bundle', 'Policy bundle current', !i.fleet ? 'info' : i.fleet.bundle_current ? 'ok' : 'warn', !i.fleet ? 'Not enrolled in a fleet: local policies apply.' : i.fleet.bundle_current ? 'The latest signed bundle is applied.' : 'A newer bundle is available and has not been applied.', i.fleet && !i.fleet.bundle_current ? { label: 'Check connection', instructions: 'Check that the device can reach the fleet server, then wait one sync interval.' } : undefined);
  add('server', 'Server connection', !i.fleet ? 'info' : i.fleet.connected ? 'ok' : 'fail', !i.fleet ? 'Personal mode: no server connection is needed.' : i.fleet.connected ? 'Connected.' : `Not connected${i.fleet.last_sync_at ? ` since ${new Date(i.fleet.last_sync_at).toISOString()}` : ''}.`, i.fleet && !i.fleet.connected ? { label: 'Fix', instructions: 'Check the network and the server address in Settings, then retry. The device keeps enforcing its last good bundle meanwhile.' } : undefined);
  add('vault', 'Vault connectors', 'info', 'No vault connector is configured. Secret brokering is optional.');
  add('clock', 'Clock sync', 'info', 'Compare this device clock with a trusted time source. A skew of more than 5 minutes breaks signed bundles and approvals.', { label: 'How to check', instructions: 'Windows: w32tm /query /status. macOS: sntp -d time.apple.com. Linux: timedatectl status.' });
  const free = i.disk_free_mb;
  add('storage', 'Storage space', free == null ? 'info' : free < DISK_FAIL_MB ? 'fail' : free < DISK_WARN_MB ? 'warn' : 'ok', free == null ? 'Free space could not be read.' : `${free.toLocaleString('en')} MB free on the data volume.`, free != null && free < DISK_WARN_MB ? { label: 'Lower retention', target: 'settings', params: { tab: 'data' } } : undefined);
  if (i.config_error) add('config', 'Configuration file', 'fail', `The configuration file has a problem: ${i.config_error}. Defaults are in use.`, { label: 'Open settings', target: 'settings' });
  return out;
}

export const HEALTH_ICON: Record<HealthState, string> = { ok: '✓', warn: '!', fail: '✕', info: 'i' };
/** Checklist progress for the ring: items that are not failing or warning count as done. */
export const healthProgress = (items: HealthItem[]) => ({ done: items.filter((x) => x.state === 'ok' || x.state === 'info').length, total: items.length });
