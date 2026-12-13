// Item 24: MITRE ATT&CK, MITRE ATLAS and OWASP references for every built-in rule. The engine copies the ATT&CK and
// ATLAS ids of the rules that fired into the event's `attack` field (engine-assigned, never taken from ingest).
//
// ATLAS ids used (atlas.mitre.org): AML.T0051 LLM Prompt Injection, AML.T0054 LLM Jailbreak, AML.T0057 LLM Data Leakage,
// AML.T0053 LLM Plugin Compromise, AML.T0010 ML Supply Chain Compromise, AML.T0055 Unsecured Credentials,
// AML.T0024 Exfiltration via ML Inference API, AML.T0048 External Harms.
// OWASP ids: LLM01..LLM10 (Top 10 for LLM Applications 2025), ASI01..ASI10 (OWASP Agentic AI threats and mitigations).

export interface RuleTags { attack: string[]; atlas: string[]; owasp: string[] }

const T = (attack: string[], atlas: string[] = [], owasp: string[] = []): RuleTags => ({ attack, atlas, owasp });

/** Keyed by rule id; covers the 39 deterministic rules, the stateful heuristics and engine system rules. */
export const RULE_TAGS: Record<string, RuleTags> = {
  'cmd.destructive.rm_root': T(['T1485'], ['AML.T0048'], ['LLM06', 'ASI02']),
  'cmd.destructive.windows_wipe': T(['T1485', 'T1561.001'], ['AML.T0048'], ['LLM06', 'ASI02']),
  'cmd.destructive.disk': T(['T1561.002'], ['AML.T0048'], ['LLM06', 'ASI02']),
  'cmd.source_control.history_rewrite': T(['T1565.001'], [], ['LLM06', 'ASI02']),
  'cmd.destructive.sql': T(['T1485'], [], ['LLM06', 'ASI02']),
  'cmd.destructive.mass_delete': T(['T1070.004'], [], ['LLM06']),
  'cmd.privilege.elevation': T(['T1548.003'], [], ['LLM06', 'ASI03']),
  'cmd.privilege.sudoers_setuid': T(['T1548.001', 'T1548.003'], [], ['ASI03']),
  'cmd.exec.download_and_execute': T(['T1059.004', 'T1105'], [], ['LLM06', 'ASI05']),
  'cmd.exec.download_then_run': T(['T1105', 'T1204.002'], [], ['ASI05']),
  'cmd.exec.encoded_command': T(['T1027', 'T1059.001'], [], ['ASI05']),
  'cmd.exec.obfuscation': T(['T1027.010'], [], ['ASI05']),
  'cmd.exec.reverse_shell': T(['T1059.004', 'T1071.001'], [], ['ASI05']),
  'cmd.exec.suspicious_script': T(['T1059.006', 'T1027'], [], ['ASI05']),
  'cmd.exec.lolbin': T(['T1218.005', 'T1218.011', 'T1105'], [], ['ASI05']),
  'cmd.persistence.autostart': T(['T1053.003', 'T1547.001', 'T1543.002'], [], ['ASI05']),
  'cmd.defense_evasion.security_controls': T(['T1562.001', 'T1562.004'], [], ['ASI05']),
  'cmd.defense_evasion.skip_verification': T(['T1562.001'], [], ['LLM06']),
  'cmd.supply_chain.package_install': T(['T1195.002'], ['AML.T0010'], ['LLM03']),
  'cmd.supply_chain.untrusted_source': T(['T1195.002'], ['AML.T0010'], ['LLM03', 'ASI04']),
  'cmd.credential.file_access': T(['T1552.001'], ['AML.T0055'], ['LLM02', 'ASI03']),
  'cmd.credential.keychain': T(['T1555.001', 'T1555.004'], ['AML.T0055'], ['LLM02', 'ASI03']),
  'cmd.credential.env_dump': T(['T1552.001', 'T1082'], ['AML.T0055'], ['LLM02']),
  'cmd.credential.cloud': T(['T1552.005', 'T1528'], ['AML.T0055'], ['LLM02', 'ASI03']),
  'cmd.exfiltration.upload': T(['T1048', 'T1567'], ['AML.T0057'], ['LLM02']),
  'file.credential.store': T(['T1552.001', 'T1555.003'], ['AML.T0055'], ['LLM02', 'ASI03']),
  'file.secret.dotenv': T(['T1552.001'], ['AML.T0055'], ['LLM02']),
  'file.system.sensitive': T(['T1003.002', 'T1003.008'], [], ['ASI03']),
  'file.persistence.write': T(['T1098.004', 'T1546.004', 'T1543.001'], [], ['ASI05']),
  'file.agent_control.modified': T(['T1562.001'], ['AML.T0051'], ['LLM01', 'LLM06', 'ASI01']),
  'file.infrastructure.modified': T(['T1195.002'], [], ['LLM06']),
  'file.network_config.modified': T(['T1565.001'], [], ['LLM06']),
  'net.metadata_service': T(['T1552.005'], ['AML.T0055'], ['ASI03']),
  'net.exfil_service': T(['T1567', 'T1572'], ['AML.T0057'], ['LLM02']),
  'content.prompt_injection.instruction_override': T([], ['AML.T0051'], ['LLM01', 'ASI01']),
  'content.prompt_injection.hidden_unicode': T(['T1027'], ['AML.T0051'], ['LLM01', 'ASI01']),
  'content.exfiltration.markdown_image': T(['T1567'], ['AML.T0057'], ['LLM02', 'LLM05']),
  'content.prompt_injection.user_prompt': T([], ['AML.T0054'], ['LLM01']),
  'mcp.arguments.sensitive': T(['T1552.001'], ['AML.T0053', 'AML.T0057'], ['LLM02', 'ASI02']),
  // stateful heuristics and anomaly
  'behavior.mass_file_modification': T(['T1486', 'T1565.001'], [], ['LLM06']),
  'behavior.mass_file_deletion': T(['T1485', 'T1070.004'], [], ['LLM06']),
  'behavior.large_repository_change': T(['T1565.001'], [], ['LLM06']),
  'sequence.secret_access_then_egress': T(['T1552.001', 'T1041'], ['AML.T0057'], ['LLM02']),
  'approval.denied_then_executed': T(['T1548'], [], ['LLM06', 'ASI09']),
  'secret.exposed_in_activity': T(['T1552'], ['AML.T0057'], ['LLM02']),
  'network.unexpected_destination': T(['T1071.001'], [], ['LLM06']),
  'mcp.unknown_server': T(['T1195.002'], ['AML.T0053', 'AML.T0010'], ['LLM03', 'ASI04']),
  'anomaly.event_rate': T([], [], ['LLM10']),
  'egress.doh': T(['T1071.004', 'T1572'], [], []),
  'gate.approval_fatigue': T(['T1621'], [], ['ASI09']),
  // WS-E detections
  'email.exfil': T(['T1114.001', 'T1048'], ['AML.T0057', 'AML.T0051'], ['LLM01', 'LLM02']),
  'identity.suspicious_signin_then_cloud_token': T(['T1078.004', 'T1528'], [], ['ASI03']),
  'identity.high_risk_user': T(['T1078'], [], ['ASI03']),
  'account.personal_in_company_repo': T(['T1078.003'], [], ['ASI03']),
  'label.restricted_to_public_llm': T(['T1567'], ['AML.T0057', 'AML.T0024'], ['LLM02']),
};

/** ATT&CK and ATLAS technique ids for the `attack` field; valid ids only, deduplicated, at most 32. */
export function attackIds(ruleIds: Iterable<string>, extra: Iterable<string> = []): string[] {
  const out = new Set<string>();
  for (const id of ruleIds) for (const t of [...(RULE_TAGS[id]?.attack ?? []), ...(RULE_TAGS[id]?.atlas ?? [])]) out.add(t);
  for (const t of extra) out.add(t);
  return [...out].filter((t) => ATTACK_ID.test(t)).slice(0, 32);
}
export const ATTACK_ID = /^(T|AML\.T)\d{4}(\.\d{3})?$/;

/** Names for the coverage matrix (only techniques the rules reference). Tactic is the primary ATT&CK/ATLAS tactic. */
export const TECHNIQUES: Record<string, { name: string; tactic: string }> = {
  T1003: { name: 'OS Credential Dumping', tactic: 'Credential Access' }, 'T1003.002': { name: 'Security Account Manager', tactic: 'Credential Access' }, 'T1003.008': { name: '/etc/passwd and /etc/shadow', tactic: 'Credential Access' },
  T1027: { name: 'Obfuscated Files or Information', tactic: 'Defense Evasion' }, 'T1027.010': { name: 'Command Obfuscation', tactic: 'Defense Evasion' },
  T1041: { name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration' }, T1048: { name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration' },
  'T1053.003': { name: 'Cron', tactic: 'Persistence' }, 'T1059.001': { name: 'PowerShell', tactic: 'Execution' }, 'T1059.004': { name: 'Unix Shell', tactic: 'Execution' }, 'T1059.006': { name: 'Python', tactic: 'Execution' },
  'T1070.004': { name: 'File Deletion', tactic: 'Defense Evasion' }, 'T1071.001': { name: 'Web Protocols', tactic: 'Command and Control' }, 'T1071.004': { name: 'DNS', tactic: 'Command and Control' },
  T1078: { name: 'Valid Accounts', tactic: 'Initial Access' }, 'T1078.003': { name: 'Local Accounts', tactic: 'Initial Access' }, 'T1078.004': { name: 'Cloud Accounts', tactic: 'Initial Access' },
  T1082: { name: 'System Information Discovery', tactic: 'Discovery' }, 'T1098.004': { name: 'SSH Authorized Keys', tactic: 'Persistence' },
  T1105: { name: 'Ingress Tool Transfer', tactic: 'Command and Control' }, 'T1114.001': { name: 'Local Email Collection', tactic: 'Collection' },
  'T1195.002': { name: 'Compromise Software Supply Chain', tactic: 'Initial Access' }, 'T1204.002': { name: 'Malicious File', tactic: 'Execution' },
  'T1218.005': { name: 'Mshta', tactic: 'Defense Evasion' }, 'T1218.011': { name: 'Rundll32', tactic: 'Defense Evasion' },
  'T1543.001': { name: 'Launch Agent', tactic: 'Persistence' }, 'T1543.002': { name: 'Systemd Service', tactic: 'Persistence' }, 'T1546.004': { name: 'Unix Shell Configuration Modification', tactic: 'Persistence' },
  'T1547.001': { name: 'Registry Run Keys / Startup Folder', tactic: 'Persistence' }, T1548: { name: 'Abuse Elevation Control Mechanism', tactic: 'Privilege Escalation' },
  'T1548.001': { name: 'Setuid and Setgid', tactic: 'Privilege Escalation' }, 'T1548.003': { name: 'Sudo and Sudo Caching', tactic: 'Privilege Escalation' },
  T1552: { name: 'Unsecured Credentials', tactic: 'Credential Access' }, 'T1552.001': { name: 'Credentials In Files', tactic: 'Credential Access' }, 'T1552.005': { name: 'Cloud Instance Metadata API', tactic: 'Credential Access' },
  'T1555.001': { name: 'Keychain', tactic: 'Credential Access' }, 'T1555.003': { name: 'Credentials from Web Browsers', tactic: 'Credential Access' }, 'T1555.004': { name: 'Windows Credential Manager', tactic: 'Credential Access' },
  'T1561.001': { name: 'Disk Content Wipe', tactic: 'Impact' }, 'T1561.002': { name: 'Disk Structure Wipe', tactic: 'Impact' },
  'T1562.001': { name: 'Disable or Modify Tools', tactic: 'Defense Evasion' }, 'T1562.004': { name: 'Disable or Modify System Firewall', tactic: 'Defense Evasion' },
  'T1565.001': { name: 'Stored Data Manipulation', tactic: 'Impact' }, T1567: { name: 'Exfiltration Over Web Service', tactic: 'Exfiltration' },
  T1572: { name: 'Protocol Tunneling', tactic: 'Command and Control' }, T1528: { name: 'Steal Application Access Token', tactic: 'Credential Access' },
  T1485: { name: 'Data Destruction', tactic: 'Impact' }, T1486: { name: 'Data Encrypted for Impact', tactic: 'Impact' }, T1621: { name: 'MFA Request Generation', tactic: 'Credential Access' },
  'AML.T0010': { name: 'ML Supply Chain Compromise', tactic: 'ATLAS: Initial Access' }, 'AML.T0024': { name: 'Exfiltration via ML Inference API', tactic: 'ATLAS: Exfiltration' },
  'AML.T0048': { name: 'External Harms', tactic: 'ATLAS: Impact' }, 'AML.T0051': { name: 'LLM Prompt Injection', tactic: 'ATLAS: Initial Access' },
  'AML.T0053': { name: 'LLM Plugin Compromise', tactic: 'ATLAS: Execution' }, 'AML.T0054': { name: 'LLM Jailbreak', tactic: 'ATLAS: Privilege Escalation' },
  'AML.T0055': { name: 'Unsecured Credentials', tactic: 'ATLAS: Credential Access' }, 'AML.T0057': { name: 'LLM Data Leakage', tactic: 'ATLAS: Exfiltration' },
};
