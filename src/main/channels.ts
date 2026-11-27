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
  // WS-E: integrations (items 22 to 27, 47 to 51)
  'rules.list', 'rules.detail', 'rules.import', 'rules.enable', 'rules.remove', 'coverage.attack',
  'siem.list', 'siem.save', 'siem.remove', 'siem.test', 'siem.replay', 'siem.dlq', 'siem.retry',
  'connector.list', 'connector.save', 'connector.remove', 'connector.test', 'connector.sync',
  'identity.users', 'identity.user', 'identity.revoke',
  'notify.routes', 'notify.route_save', 'notify.route_remove', 'notify.deliveries', 'notify.retry', 'notify.send_test',
  'posture', 'labels.list', 'labels.save', 'labels.remove', 'mdm.devices', 'mdm.deploy', 'deploy.packages',
  'ai.list', 'ai.scan', 'ai.approve', 'ai.shadow', 'workloads', 'accounts.sessions',
] as const;
export type Channel = (typeof CHANNELS)[number];
