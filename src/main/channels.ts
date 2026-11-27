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
  // WS-G: anomaly baselines, canaries, usage and budgets, rollback, replay, sandbox, offline bundles
  'baselines', 'anomaly.feedback', 'canaries', 'canaries.deploy', 'canaries.retire',
  'usage', 'budgets', 'budget.save', 'budget.remove', 'session.pause', 'session.resume',
  'snapshots', 'rollback.plan', 'rollback.run', 'replay', 'replay.content',
  'sandbox.status', 'sandbox.run', 'sandbox.changes', 'sandbox.merge', 'sandbox.stop', 'pick.folder',
  'offline.bundles', 'offline.import',
] as const;
export type Channel = (typeof CHANNELS)[number];
