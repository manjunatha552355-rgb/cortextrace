// The only IPC channels the renderer may invoke. Shared by preload (allow-list) and main (one zod schema per channel),
// so a channel cannot exist in one place without the other.
export const CHANNELS = [
  'overview', 'events', 'events.count', 'event', 'agents', 'agent.trust', 'sessions', 'session', 'detections', 'alerts', 'alert.status',
  'graph', 'processes', 'system', 'analytics', 'inventory', 'rules', 'config.get', 'config.update', 'integrations', 'integration.set',
  'maintenance.integrity', 'maintenance.retention', 'maintenance.rediscover', 'export.events', 'export.diagnostics', 'open.dataDir', 'open.path', 'app.quit',
  'security.status', 'audit.list', 'audit.get', 'audit.verify', 'audit.export',
  // M2a: gate, approvals, gate policies, kill switch, egress
  'gate.pending', 'gate.respond', 'gate.answer', 'gate.bulk', 'gate.decisions', 'gate.similar',
  'policy.list', 'policy.get', 'policy.versions', 'policy.lint', 'policy.save', 'policy.test', 'policy.promote', 'policy.rollback', 'policy.remove', 'policy.dryrun',
  'session.kill',
  // WS-I: compliance evidence packs (item 29) and rule marketplace (item 36)
  'compliance.frameworks', 'compliance.status', 'compliance.generate', 'compliance.packs', 'compliance.pack_export', 'compliance.pack_remove',
  'marketplace.catalog', 'marketplace.refresh', 'marketplace.item', 'marketplace.install', 'marketplace.install_file', 'marketplace.promote', 'marketplace.uninstall', 'marketplace.trust_key',
  // WS-A: secrets broker, vaults, redaction, exposure correlation
  'broker.status', 'broker.vault_save', 'broker.vault_remove', 'broker.vault_test', 'broker.credential_set', 'broker.credential_remove', 'broker.ref_save', 'broker.ref_remove',
  'broker.revoke', 'broker.usage', 'broker.choose_ttl', 'broker.scan', 'broker.rawkey_migrate',
  'redaction.test', 'redaction.log', 'redaction.settings', 'redaction.ca', 'redaction.ca_remove', 'exposure.list', 'destination.block', 'detection.mark_expected',
  'egress.status', 'egress.rules', 'egress.rule_add', 'egress.rule_remove', 'egress.proposal', 'egress.enforce', 'egress.blocked', 'egress.request_access',
  // WS-G: anomaly baselines, canaries, usage and budgets, rollback, replay, sandbox, offline bundles
  'baselines', 'anomaly.feedback', 'canaries', 'canaries.deploy', 'canaries.retire',
  'usage', 'budgets', 'budget.save', 'budget.remove', 'session.pause', 'session.resume',
  'snapshots', 'rollback.plan', 'rollback.run', 'replay', 'replay.content',
  'sandbox.status', 'sandbox.run', 'sandbox.changes', 'sandbox.merge', 'sandbox.stop', 'pick.folder',
  'offline.bundles', 'offline.import',
  // WS-F: guided onboarding self-test (item 60)
  'selftest.run', 'export.save',
  // WS-B: MCP and supply chain, injection, classification, git, LLM, identity, threat intel (items 9 to 14, 16, 40, 42, 45)
  'mcp.list', 'mcp.get', 'mcp.set_status', 'mcp.manifest_decide', 'mcp.diff', 'mcp.discover', 'mcp.rewrite', 'mcp.restore',
  'packages.list', 'packages.check',
  'classification.list', 'classification.save', 'classification.remove', 'classification.test',
  'llm.providers', 'llm.save', 'llm.remove', 'llm.shadow', 'llm.shadow_dismiss',
  'intel.status', 'intel.indicators', 'intel.matches', 'intel.sync', 'intel.import', 'intel.suppress', 'intel.retrohunt',
  'identity.list', 'identity.exceptions', 'identity.exception_request', 'identity.exception_decide',
  'injection.recent', 'injection.chain', 'injection.false_positive',
  'git.hooks_status', 'git.hooks_install', 'git.hooks_remove',
  // WS-D: consent (76 to 78), escalations (79), backups and legal holds (81)
  'consent.status', 'consent.give', 'consent.defer', 'consent.withdraw', 'consent.list', 'consent.export', 'notice.versions',
  'escalation.list', 'escalation.ack', 'escalation.resolve', 'backup.status', 'backup.run', 'backup.verify', 'hold.create', 'hold.release', 'governance.rotate_key',
  // WS-E: integrations (items 22 to 27, 47 to 51)
  'rules.list', 'rules.detail', 'rules.import', 'rules.enable', 'rules.remove', 'coverage.attack',
  'siem.list', 'siem.save', 'siem.remove', 'siem.test', 'siem.replay', 'siem.dlq', 'siem.retry',
  'connector.list', 'connector.save', 'connector.remove', 'connector.test', 'connector.sync',
  'identity.users', 'identity.user', 'identity.revoke',
  'notify.routes', 'notify.route_save', 'notify.route_remove', 'notify.deliveries', 'notify.retry', 'notify.send_test',
  'posture', 'labels.list', 'labels.save', 'labels.remove', 'mdm.devices', 'mdm.deploy', 'deploy.packages',
  // WS-H: the sensor on this device (items 62 to 75), read-only
  'sensor.status', 'sensor.commands',
  'ai.list', 'ai.scan', 'ai.approve', 'ai.shadow', 'workloads', 'accounts.sessions',
] as const;
export type Channel = (typeof CHANNELS)[number];
