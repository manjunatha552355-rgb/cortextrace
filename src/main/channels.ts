// The only IPC channels the renderer may invoke. Shared by preload (allow-list) and main (one zod schema per channel),
// so a channel cannot exist in one place without the other.
export const CHANNELS = [
  'overview', 'events', 'events.count', 'event', 'agents', 'agent.trust', 'sessions', 'session', 'detections', 'alerts', 'alert.status',
  'graph', 'processes', 'system', 'analytics', 'inventory', 'rules', 'config.get', 'config.update', 'integrations', 'integration.set',
  'maintenance.integrity', 'maintenance.retention', 'maintenance.rediscover', 'export.events', 'export.diagnostics', 'open.dataDir', 'open.path', 'app.quit',
  'security.status', 'audit.list', 'audit.get', 'audit.verify', 'audit.export',
] as const;
export type Channel = (typeof CHANNELS)[number];
