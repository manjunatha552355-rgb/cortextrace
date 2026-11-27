// The only IPC channels the renderer may invoke. Shared by preload (allow-list) and main (one zod schema per channel),
// so a channel cannot exist in one place without the other.
export const CHANNELS = [
  'overview', 'events', 'events.count', 'event', 'agents', 'agent.trust', 'sessions', 'session', 'detections', 'alerts', 'alert.status',
  'graph', 'processes', 'system', 'analytics', 'inventory', 'rules', 'config.get', 'config.update', 'integrations', 'integration.set',
  'maintenance.integrity', 'maintenance.retention', 'maintenance.rediscover', 'export.events', 'export.diagnostics', 'open.dataDir', 'open.path', 'app.quit',
  'security.status', 'audit.list', 'audit.get', 'audit.verify', 'audit.export',
  // M2a: gate, approvals, gate policies, kill switch, egress
  'gate.pending', 'gate.respond', 'gate.bulk', 'gate.decisions', 'gate.similar',
  'policy.list', 'policy.get', 'policy.versions', 'policy.lint', 'policy.save', 'policy.test', 'policy.promote', 'policy.rollback', 'policy.remove', 'policy.dryrun',
  'session.kill',
  'egress.status', 'egress.rules', 'egress.rule_add', 'egress.rule_remove', 'egress.proposal', 'egress.enforce', 'egress.blocked', 'egress.request_access',
  // WS-D: consent (76 to 78), escalations (79), backups and legal holds (81)
  'consent.status', 'consent.give', 'consent.defer', 'consent.withdraw', 'consent.list', 'consent.export', 'notice.versions',
  'escalation.list', 'escalation.ack', 'escalation.resolve', 'backup.status', 'backup.run', 'backup.verify', 'hold.create', 'hold.release',
] as const;
export type Channel = (typeof CHANNELS)[number];
