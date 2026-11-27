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
  // WS-A: secrets broker, vaults, redaction, exposure correlation
  'broker.status', 'broker.vault_save', 'broker.vault_remove', 'broker.vault_test', 'broker.credential_set', 'broker.credential_remove', 'broker.ref_save', 'broker.ref_remove',
  'broker.revoke', 'broker.usage', 'broker.choose_ttl', 'broker.scan', 'broker.rawkey_migrate',
  'redaction.test', 'redaction.log', 'redaction.settings', 'redaction.ca', 'redaction.ca_remove', 'exposure.list', 'destination.block', 'detection.mark_expected',
  'egress.status', 'egress.rules', 'egress.rule_add', 'egress.rule_remove', 'egress.proposal', 'egress.enforce', 'egress.blocked', 'egress.request_access',
] as const;
export type Channel = (typeof CHANNELS)[number];
