import { DatabaseSync, type StatementSync } from 'node:sqlite';
import { mkdirSync, chmodSync, existsSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  SEVERITIES, severityRank, upgradeEvent,
  type AgentEvent, type Severity, type Detection, type AgentRecord, type SessionRecord,
} from '../core/schema.ts';

export const MIGRATIONS: string[] = [
  `CREATE TABLE IF NOT EXISTS events (
     id INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, event_version INTEGER NOT NULL, ts INTEGER NOT NULL, host_id TEXT,
     agent_id TEXT NOT NULL, agent_type TEXT NOT NULL, agent_version TEXT, session_id TEXT,
     pid INTEGER, ppid INTEGER, workspace TEXT, event_type TEXT NOT NULL, source TEXT NOT NULL,
     fidelity TEXT NOT NULL, severity INTEGER NOT NULL, duration_ms REAL, risk_score REAL NOT NULL,
     correlation_id TEXT, trace_id TEXT, span_id TEXT, parent_span_id TEXT,
     labels TEXT NOT NULL, summary TEXT, tool TEXT, payload TEXT NOT NULL
   );
   CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
   CREATE INDEX IF NOT EXISTS ix_events_session ON events(session_id, ts);
   CREATE INDEX IF NOT EXISTS ix_events_agent ON events(agent_id, ts);
   CREATE INDEX IF NOT EXISTS ix_events_type ON events(event_type, ts);
   CREATE INDEX IF NOT EXISTS ix_events_agent_type ON events(agent_type, ts);
   CREATE INDEX IF NOT EXISTS ix_events_workspace ON events(workspace, ts) WHERE workspace IS NOT NULL;
   CREATE INDEX IF NOT EXISTS ix_events_tool ON events(tool, ts) WHERE tool IS NOT NULL;
   CREATE INDEX IF NOT EXISTS ix_events_type_summary ON events(event_type, summary, ts);
   CREATE INDEX IF NOT EXISTS ix_events_corr ON events(correlation_id) WHERE correlation_id IS NOT NULL;
   CREATE TABLE IF NOT EXISTS agents (
     agent_id TEXT PRIMARY KEY, agent_type TEXT NOT NULL, display_name TEXT NOT NULL, version TEXT,
     runtime TEXT NOT NULL, executable TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
     trust TEXT NOT NULL DEFAULT 'unknown', installed INTEGER NOT NULL DEFAULT 0, running INTEGER NOT NULL DEFAULT 0,
     risk_score REAL NOT NULL DEFAULT 0, meta TEXT NOT NULL DEFAULT '{}'
   );
   CREATE TABLE IF NOT EXISTS sessions (
     session_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, agent_type TEXT NOT NULL, pid INTEGER, workspace TEXT,
     user TEXT, started_at INTEGER NOT NULL, last_activity INTEGER NOT NULL, ended_at INTEGER,
     event_count INTEGER NOT NULL DEFAULT 0, risk_score REAL NOT NULL DEFAULT 0, risk TEXT NOT NULL DEFAULT '{}'
   );
   CREATE INDEX IF NOT EXISTS ix_sessions_agent ON sessions(agent_id, last_activity);
   CREATE INDEX IF NOT EXISTS ix_sessions_activity ON sessions(last_activity);
   CREATE TABLE IF NOT EXISTS detections (
     detection_id TEXT PRIMARY KEY, ts INTEGER NOT NULL, rule_id TEXT NOT NULL, rule_name TEXT NOT NULL,
     agent_id TEXT NOT NULL, agent_type TEXT NOT NULL, session_id TEXT, event_id TEXT NOT NULL,
     classification TEXT NOT NULL, dimension TEXT NOT NULL, severity INTEGER NOT NULL, confidence REAL NOT NULL,
     reason TEXT NOT NULL, evidence TEXT NOT NULL, recommended_action TEXT NOT NULL, related TEXT NOT NULL
   );
   CREATE INDEX IF NOT EXISTS ix_det_ts ON detections(ts);
   CREATE INDEX IF NOT EXISTS ix_det_session ON detections(session_id, ts);
   CREATE INDEX IF NOT EXISTS ix_det_agent ON detections(agent_id, ts);
   CREATE TABLE IF NOT EXISTS alerts (
     alert_id TEXT PRIMARY KEY, dedup_key TEXT NOT NULL, incident_id TEXT NOT NULL, first_ts INTEGER NOT NULL,
     last_ts INTEGER NOT NULL, count INTEGER NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,
     severity INTEGER NOT NULL, agent_id TEXT NOT NULL, agent_type TEXT NOT NULL, session_id TEXT,
     detection_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', acked_at INTEGER
   );
   CREATE INDEX IF NOT EXISTS ix_alerts_dedup ON alerts(dedup_key, last_ts);
   CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(last_ts);
   CREATE TABLE IF NOT EXISTS inventory (
     kind TEXT NOT NULL, id TEXT NOT NULL, updated INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (kind, id)
   );
   CREATE TABLE IF NOT EXISTS baselines (
     agent_type TEXT NOT NULL, metric TEXT NOT NULL, mean REAL NOT NULL, var REAL NOT NULL, n INTEGER NOT NULL,
     PRIMARY KEY (agent_type, metric)
   );`,
  // v2 (M1): event schema v2 columns (old rows keep event_version=1 and are upgraded on read), audit chain (items 28, 80).
  `ALTER TABLE events ADD COLUMN tenant_id TEXT;
   ALTER TABLE events ADD COLUMN device_id TEXT;
   ALTER TABLE events ADD COLUMN user_id TEXT;
   ALTER TABLE events ADD COLUMN classification TEXT;
   ALTER TABLE events ADD COLUMN decision TEXT;
   ALTER TABLE events ADD COLUMN attack TEXT;
   CREATE TABLE audit_log (
     seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, tenant_id TEXT, actor TEXT NOT NULL, action TEXT NOT NULL,
     category TEXT NOT NULL, target TEXT NOT NULL, subject TEXT, before TEXT, after TEXT, reason TEXT,
     request_id TEXT NOT NULL, links TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
   );
   CREATE INDEX ix_audit_category ON audit_log(category, seq);
   CREATE INDEX ix_audit_subject ON audit_log(subject, seq) WHERE subject IS NOT NULL;
   CREATE INDEX ix_audit_action ON audit_log(action, seq);
   CREATE TABLE audit_anchors (
     seq INTEGER PRIMARY KEY, head_hash TEXT NOT NULL, anchored_at INTEGER NOT NULL, location TEXT NOT NULL
   );
   CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
   -- Append-only in the database itself. Stops bugs and accidental edits; a same-user attacker can drop these
   -- triggers, which is what the anchors (and the remote anchor receiver) exist to detect.
   CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
   CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
   CREATE TRIGGER audit_anchors_no_update BEFORE UPDATE ON audit_anchors BEGIN SELECT RAISE(ABORT, 'audit_anchors is append-only'); END;
   CREATE TRIGGER audit_anchors_no_delete BEFORE DELETE ON audit_anchors BEGIN SELECT RAISE(ABORT, 'audit_anchors is append-only'); END;`,
  // v2 (M2a): pre-execution gate, approvals, gate policies, egress allowlists, killed sessions.
  `ALTER TABLE sessions ADD COLUMN status TEXT NOT NULL DEFAULT 'active';
   CREATE TABLE gate_decisions (
     decision_id TEXT PRIMARY KEY, ts INTEGER NOT NULL, event_id TEXT, session_id TEXT, agent_id TEXT NOT NULL, agent_type TEXT NOT NULL,
     action_kind TEXT NOT NULL, action_hash TEXT NOT NULL, target TEXT NOT NULL, rule_ids TEXT NOT NULL, policy_ids TEXT NOT NULL,
     decision TEXT NOT NULL, would_decision TEXT NOT NULL, decided_by TEXT NOT NULL, mode TEXT NOT NULL, severity TEXT NOT NULL,
     risk_score REAL NOT NULL, latency_ms REAL NOT NULL, reason TEXT NOT NULL, approval_id TEXT
   );
   CREATE INDEX ix_gate_ts ON gate_decisions(ts);
   CREATE INDEX ix_gate_hash ON gate_decisions(action_hash, ts);
   CREATE INDEX ix_gate_session ON gate_decisions(session_id, ts);
   CREATE TABLE approvals (
     approval_id TEXT PRIMARY KEY, decision_id TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
     status TEXT NOT NULL, kind TEXT NOT NULL, request TEXT NOT NULL, severity TEXT NOT NULL, risk_score REAL NOT NULL,
     reasons TEXT NOT NULL, session_id TEXT, agent_type TEXT NOT NULL, requester TEXT, approver TEXT, channel TEXT,
     verdict TEXT, reason TEXT, decided_at INTEGER
   );
   CREATE INDEX ix_approvals_status ON approvals(status, created_at);
   CREATE TABLE gate_policies (
     policy_id TEXT PRIMARY KEY, name TEXT NOT NULL, current_version INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0,
     created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL
   );
   CREATE TABLE gate_policy_versions (
     policy_id TEXT NOT NULL, version INTEGER NOT NULL, yaml TEXT NOT NULL, sha256 TEXT NOT NULL, mode TEXT NOT NULL,
     change_comment TEXT NOT NULL, author TEXT NOT NULL, created_at INTEGER NOT NULL, signature TEXT,
     PRIMARY KEY (policy_id, version)
   );
   CREATE TABLE egress_rules (
     rule_id TEXT PRIMARY KEY, scope TEXT NOT NULL, host_pattern TEXT, cidr TEXT, port INTEGER, protocol TEXT NOT NULL DEFAULT 'tcp',
     action TEXT NOT NULL, expires_at INTEGER, source TEXT NOT NULL, created_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE INDEX ix_egress_rules_scope ON egress_rules(scope);
   CREATE TABLE egress_learned (
     agent_type TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
     count INTEGER NOT NULL, PRIMARY KEY (agent_type, host, port)
   );`,  // ---- WS-A (items 5 to 8): secrets broker, vault connectors, correlation exceptions, raw-key findings ----
  // No secret values in any of these tables: references, fingerprints (first 8 hex of SHA-256) and settings only.
  `CREATE TABLE vaults (
     vault_id TEXT PRIMARY KEY, type TEXT NOT NULL, display_name TEXT NOT NULL, auth_method TEXT NOT NULL, config_json TEXT NOT NULL,
     status TEXT NOT NULL DEFAULT 'unknown', last_ok_at INTEGER, last_error TEXT, wider_than_needed INTEGER NOT NULL DEFAULT 0,
     tenant_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE secret_refs (
     ref_id TEXT PRIMARY KEY, vault_id TEXT NOT NULL, path TEXT NOT NULL, kind TEXT NOT NULL, scope_agents TEXT NOT NULL, scope_users TEXT NOT NULL,
     purpose TEXT NOT NULL, max_ttl_s INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'ok', last_used_at INTEGER, use_count INTEGER NOT NULL DEFAULT 0,
     tenant_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE issued_tokens (
     token_id TEXT PRIMARY KEY, ref_id TEXT NOT NULL, vault_id TEXT NOT NULL, session_id TEXT NOT NULL, agent_type TEXT NOT NULL,
     issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, revoke_cause TEXT, fingerprint TEXT NOT NULL,
     lease_id TEXT, revocable INTEGER NOT NULL, dynamic INTEGER NOT NULL, delivery TEXT NOT NULL,
     tenant_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE INDEX ix_issued_active ON issued_tokens(revoked_at, expires_at);
   CREATE INDEX ix_issued_session ON issued_tokens(session_id);
   CREATE INDEX ix_issued_ref ON issued_tokens(ref_id, issued_at);
   CREATE TABLE correlation_exceptions (
     exception_id TEXT PRIMARY KEY, secret TEXT NOT NULL, host TEXT NOT NULL, agent_type TEXT, detection_id TEXT, expires_at INTEGER NOT NULL,
     tenant_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE raw_key_findings (
     finding_id TEXT PRIMARY KEY, location TEXT NOT NULL, name TEXT NOT NULL, key_type TEXT NOT NULL, fingerprint TEXT NOT NULL,
     status TEXT NOT NULL DEFAULT 'open', ref_id TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
     tenant_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL,
     UNIQUE (location, name, fingerprint)
   );`,
  // ---------- WS-G (advanced detection: items 30, 37, 38, 39, 41, 43, 44, 46). Integrator: renumber freely. ----------
  `CREATE TABLE behaviour_baselines (
     scope TEXT NOT NULL, feature TEXT NOT NULL, stats_json TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (scope, feature)
   );
   CREATE TABLE anomaly_feedback (
     scope TEXT NOT NULL, feature TEXT NOT NULL, value TEXT NOT NULL, weight REAL NOT NULL, updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL,
     PRIMARY KEY (scope, feature, value)
   );
   CREATE TABLE canaries (
     canary_id TEXT PRIMARY KEY, kind TEXT NOT NULL, location TEXT NOT NULL, device_id TEXT NOT NULL, match TEXT NOT NULL,
     created_at INTEGER NOT NULL, triggered_at INTEGER, status TEXT NOT NULL DEFAULT 'deployed'
   );
   CREATE TABLE usage (
     id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, session_id TEXT, agent_type TEXT NOT NULL, user_id TEXT, model TEXT NOT NULL,
     input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL, cached_tokens INTEGER NOT NULL DEFAULT 0, cost REAL NOT NULL,
     estimated INTEGER NOT NULL DEFAULT 0, source TEXT NOT NULL
   );
   CREATE INDEX ix_usage_ts ON usage(ts);
   CREATE INDEX ix_usage_session ON usage(session_id, ts);
   CREATE TABLE budgets (
     budget_id TEXT PRIMARY KEY, scope_type TEXT NOT NULL, scope_id TEXT NOT NULL, period TEXT NOT NULL, limit_usd REAL NOT NULL,
     hard_stop INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE snapshots (
     snapshot_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, workspace TEXT NOT NULL, kind TEXT NOT NULL, ref_or_path TEXT NOT NULL,
     files_count INTEGER NOT NULL, bytes INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, status TEXT NOT NULL
   );
   CREATE INDEX ix_snapshots_session ON snapshots(session_id);
   CREATE TABLE snapshot_files (
     snapshot_id TEXT NOT NULL, rel_path TEXT NOT NULL, version INTEGER NOT NULL, ts INTEGER NOT NULL, sha256 TEXT, size INTEGER NOT NULL,
     PRIMARY KEY (snapshot_id, rel_path, version)
   );
   CREATE TABLE sandbox_runs (
     run_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, profile TEXT NOT NULL, platform TEXT NOT NULL, mechanism TEXT NOT NULL,
     workspace TEXT NOT NULL, work_dir TEXT NOT NULL, command TEXT NOT NULL, started_at INTEGER NOT NULL, ended_at INTEGER,
     exit_code INTEGER, status TEXT NOT NULL
   );
   CREATE TABLE offline_bundles (
     sha256 TEXT PRIMARY KEY, type TEXT NOT NULL, version INTEGER NOT NULL, key_id TEXT NOT NULL, signature TEXT NOT NULL,
     content_created_at INTEGER NOT NULL, imported_at INTEGER NOT NULL, imported_by TEXT NOT NULL, content TEXT NOT NULL
   );
   ALTER TABLE sessions ADD COLUMN sandbox_profile TEXT;`,
  // ===== WS-B (items 9 to 14, 16, 40, 42, 45): MCP and supply chain. One block; the integrator renumbers. =====
  // Tables named in the spec data model keep their spec names; helper tables carry the wsb_ prefix.
  `CREATE TABLE mcp_servers (
     server_id TEXT PRIMARY KEY, name TEXT NOT NULL, transport TEXT NOT NULL, command TEXT, url TEXT, source TEXT NOT NULL,
     source_digest TEXT, publisher TEXT, version TEXT, unpinned INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, scope TEXT NOT NULL DEFAULT '[]',
     risk_score REAL NOT NULL DEFAULT 0, risk_factors TEXT NOT NULL DEFAULT '[]', configs TEXT NOT NULL DEFAULT '[]', destinations TEXT NOT NULL DEFAULT '[]',
     dynamic_tools TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, devices_count INTEGER NOT NULL DEFAULT 1,
     tenant_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE mcp_tools (
     server_id TEXT NOT NULL, tool_name TEXT NOT NULL, description TEXT NOT NULL, input_schema TEXT NOT NULL, annotations TEXT NOT NULL,
     PRIMARY KEY (server_id, tool_name)
   );
   CREATE TABLE mcp_manifests (
     server_id TEXT NOT NULL, sha256 TEXT NOT NULL, version TEXT, canonical_json TEXT NOT NULL, status TEXT NOT NULL,
     poisoning TEXT NOT NULL DEFAULT '[]', approved_by TEXT, approved_at INTEGER, created_at INTEGER NOT NULL,
     PRIMARY KEY (server_id, sha256)
   );
   CREATE TABLE capability_snapshots (
     subject_type TEXT NOT NULL, subject_id TEXT NOT NULL, version TEXT, sha256 TEXT NOT NULL, capabilities_json TEXT NOT NULL, created_at INTEGER NOT NULL,
     PRIMARY KEY (subject_type, subject_id, sha256)
   );
   CREATE TABLE packages (
     ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', first_seen INTEGER NOT NULL, checked_at INTEGER NOT NULL,
     verdict TEXT NOT NULL, risk_score REAL NOT NULL, signals_json TEXT NOT NULL, suggestion TEXT, stale INTEGER NOT NULL DEFAULT 0, installed_by_session TEXT,
     PRIMARY KEY (ecosystem, name, version)
   );
   CREATE TABLE wsb_package_meta (
     ecosystem TEXT NOT NULL, name TEXT NOT NULL, meta TEXT NOT NULL, fetched_at INTEGER NOT NULL, PRIMARY KEY (ecosystem, name)
   );
   CREATE TABLE agent_identities (
     agent_type TEXT NOT NULL, binary_sha256 TEXT NOT NULL, version TEXT, binary_path TEXT NOT NULL, signature_status TEXT NOT NULL,
     publisher TEXT, cert_sha256 TEXT, detail TEXT NOT NULL, first_seen INTEGER NOT NULL, first_seen_device TEXT, last_verified INTEGER NOT NULL,
     PRIMARY KEY (agent_type, binary_sha256)
   );
   CREATE TABLE wsb_identity_exceptions (
     exception_id TEXT PRIMARY KEY, agent_type TEXT NOT NULL, binary_sha256 TEXT, reason TEXT NOT NULL, status TEXT NOT NULL,
     requested_by TEXT NOT NULL, approved_by TEXT, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL
   );
   CREATE TABLE classifications (
     rule_id TEXT PRIMARY KEY, pattern_type TEXT NOT NULL, pattern TEXT NOT NULL, label TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0,
     tenant_id TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE content_provenance (
     id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, session_id TEXT, source_type TEXT NOT NULL, source_ref TEXT NOT NULL, hash TEXT NOT NULL,
     trust TEXT NOT NULL, injection_score REAL NOT NULL, detectors TEXT NOT NULL, event_id TEXT
   );
   CREATE INDEX ix_provenance_session ON content_provenance(session_id, ts);
   CREATE TABLE llm_endpoints (
     endpoint_id TEXT PRIMARY KEY, provider TEXT NOT NULL, host_pattern TEXT NOT NULL, region TEXT, models TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL,
     updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL
   );
   CREATE TABLE wsb_shadow_ai (
     host TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, count INTEGER NOT NULL, agents TEXT NOT NULL, shape TEXT NOT NULL
   );
   CREATE TABLE indicators (
     indicator_id TEXT PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL, confidence INTEGER NOT NULL, description TEXT NOT NULL DEFAULT '',
     first_seen INTEGER NOT NULL, expires_at INTEGER, suppressed INTEGER NOT NULL DEFAULT 0, suppress_reason TEXT, UNIQUE (type, value, source)
   );
   CREATE INDEX ix_indicators_value ON indicators(type, value);
   CREATE TABLE indicator_matches (
     match_id TEXT PRIMARY KEY, indicator_id TEXT NOT NULL, event_id TEXT, event_ts INTEGER, matched_at INTEGER NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL,
     UNIQUE (indicator_id, event_id)
   );`,
  // ---- WS-H: privileged sensor tables (items 62 to 75). Integrator: renumber/merge with the other workstreams' migrations. ----
  `CREATE TABLE sensor_quarantine (
     quarantine_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, original_path TEXT NOT NULL, device_id TEXT NOT NULL, reason TEXT NOT NULL,
     quarantined_at INTEGER NOT NULL, restored_at INTEGER, restored_by TEXT
   );
   CREATE TABLE sensor_ransomware_events (
     id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, pid INTEGER NOT NULL, signal TEXT NOT NULL, files_affected INTEGER NOT NULL, cached_files INTEGER NOT NULL,
     process_chain TEXT, status TEXT NOT NULL DEFAULT 'open'
   );
   CREATE TABLE sensor_file_cache_entries (
     id TEXT PRIMARY KEY, incident_id INTEGER, original_path TEXT NOT NULL, sha256 TEXT NOT NULL, bytes INTEGER NOT NULL, cached_at INTEGER NOT NULL, restored_at INTEGER
   );
   CREATE TABLE sensor_compliance_checks (
     check_id TEXT NOT NULL, device_id TEXT NOT NULL, status TEXT NOT NULL, evidence TEXT NOT NULL, checked_at INTEGER NOT NULL, PRIMARY KEY (device_id, check_id)
   );
   CREATE TABLE sensor_vulnerabilities (
     device_id TEXT NOT NULL, software TEXT NOT NULL, version TEXT, cve_id TEXT NOT NULL, cvss REAL NOT NULL, epss REAL NOT NULL, kev INTEGER NOT NULL,
     confidence TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY (device_id, software, cve_id)
   );
   CREATE TABLE sensor_browser_extensions (
     browser TEXT NOT NULL, ext_id TEXT NOT NULL, version TEXT NOT NULL, permissions TEXT NOT NULL, risk_score INTEGER NOT NULL, status TEXT NOT NULL, seen_at INTEGER NOT NULL, PRIMARY KEY (browser, ext_id)
   );
   CREATE TABLE sensor_dlp_events (
     id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, channel TEXT NOT NULL, rule_id TEXT, action TEXT NOT NULL, file_sha256 TEXT, classification TEXT, justification TEXT
   );
   CREATE TABLE sensor_mail_verdicts (
     message_id_hash TEXT PRIMARY KEY, sender_domain TEXT NOT NULL, verdict TEXT NOT NULL, signals TEXT NOT NULL, action TEXT NOT NULL, ts INTEGER NOT NULL
   );
   CREATE TABLE sensor_commands (
     command_id TEXT PRIMARY KEY, type TEXT NOT NULL, issued_by TEXT NOT NULL, approved_by TEXT, reason TEXT NOT NULL, received_at INTEGER NOT NULL,
     status TEXT NOT NULL, detail TEXT NOT NULL, finished_at INTEGER
   );`,
  // ---- WS-D governance (items 76 to 79, 81). Tables prefixed ws_d_; the integrator renumbers this block. ----
  `CREATE TABLE ws_d_notice_versions (
     version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, tenant_id TEXT, generated_from_config_sha TEXT NOT NULL,
     source TEXT NOT NULL, legal_review TEXT NOT NULL, texts TEXT NOT NULL, published_at INTEGER NOT NULL
   );
   CREATE TABLE ws_d_consents (
     rec_id INTEGER PRIMARY KEY, consent_id TEXT NOT NULL, user_id TEXT NOT NULL, device_id TEXT NOT NULL, tier TEXT NOT NULL,
     notice_version TEXT NOT NULL, notice_sha256 TEXT NOT NULL, language TEXT NOT NULL, choices TEXT NOT NULL, status TEXT NOT NULL,
     method TEXT NOT NULL, given_at INTEGER, withdrawn_at INTEGER, app_version TEXT NOT NULL, device_signature TEXT NOT NULL,
     shared_comment TEXT, record TEXT NOT NULL, audit_seq INTEGER NOT NULL, created_at INTEGER NOT NULL
   );
   CREATE INDEX ix_ws_d_consents_user ON ws_d_consents(user_id, device_id, rec_id);
   CREATE INDEX ix_ws_d_consents_id ON ws_d_consents(consent_id, rec_id);
   -- Consent records are append-only: a change is a new row. Only the retention job deletes (after record_retention).
   CREATE TRIGGER ws_d_consents_no_update BEFORE UPDATE ON ws_d_consents BEGIN SELECT RAISE(ABORT, 'consent records are append-only'); END;
   CREATE TABLE ws_d_escalations (
     escalation_id TEXT PRIMARY KEY, trigger TEXT NOT NULL, user_id TEXT, device_id TEXT, notified TEXT NOT NULL, status TEXT NOT NULL,
     acknowledged_by TEXT, resolution TEXT, note TEXT, exception_expires_at INTEGER, created_at INTEGER NOT NULL, resolved_at INTEGER,
     sla_due_at INTEGER NOT NULL, sla_escalated INTEGER NOT NULL DEFAULT 0, caused_by TEXT NOT NULL, group_count INTEGER NOT NULL DEFAULT 1,
     flags TEXT NOT NULL DEFAULT '[]', delivered TEXT NOT NULL DEFAULT '[]'
   );
   CREATE INDEX ix_ws_d_escalations_status ON ws_d_escalations(status, created_at);
   CREATE TABLE ws_d_outbox (
     id INTEGER PRIMARY KEY, op TEXT NOT NULL, body TEXT NOT NULL, idempotency_key TEXT NOT NULL UNIQUE, attempts INTEGER NOT NULL DEFAULT 0,
     next_at INTEGER NOT NULL, last_error TEXT, created_at INTEGER NOT NULL
   );
   CREATE TABLE ws_d_backup_runs (
     backup_id TEXT PRIMARY KEY, type TEXT NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER, size INTEGER NOT NULL DEFAULT 0,
     location TEXT NOT NULL, status TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, detail TEXT
   );
   CREATE INDEX ix_ws_d_backup_runs ON ws_d_backup_runs(type, started_at);
   CREATE TABLE ws_d_legal_holds (
     hold_id TEXT PRIMARY KEY, scope TEXT NOT NULL, reason TEXT NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, released_at INTEGER
   );
   -- Audit retention cuts (V2_OPEN_QUESTIONS Q7): the signed anchor of the last deleted entry replaces the genesis hash.
   CREATE TABLE ws_d_audit_cuts (
     cut_seq INTEGER PRIMARY KEY, cut_hash TEXT NOT NULL, cut_at INTEGER NOT NULL, deleted INTEGER NOT NULL,
     public_key TEXT NOT NULL, signature TEXT NOT NULL
   );
   CREATE TRIGGER ws_d_audit_cuts_no_update BEFORE UPDATE ON ws_d_audit_cuts BEGIN SELECT RAISE(ABORT, 'audit cuts are append-only'); END;
   CREATE TRIGGER ws_d_audit_cuts_no_delete BEFORE DELETE ON ws_d_audit_cuts BEGIN SELECT RAISE(ABORT, 'audit cuts are append-only'); END;`,
  // ---------- WS-E (items 22 to 27, 47 to 51): integrations. Tables prefixed wse_; the integrator may renumber this block. ----------
  `CREATE TABLE wse_export_destinations (
     id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, config TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
     cursor INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'new', lag_s REAL NOT NULL DEFAULT 0, last_error TEXT,
     last_sent_at INTEGER, sent_total INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE wse_export_dlq (
     id INTEGER PRIMARY KEY, destination_id TEXT NOT NULL, event_id TEXT NOT NULL, record TEXT NOT NULL, error TEXT NOT NULL,
     attempts INTEGER NOT NULL, created_at INTEGER NOT NULL
   );
   CREATE INDEX ix_wse_dlq_dest ON wse_export_dlq(destination_id, id);
   CREATE TABLE wse_rules (
     rule_id TEXT PRIMARY KEY, source TEXT NOT NULL, title TEXT NOT NULL, level TEXT NOT NULL, yaml TEXT NOT NULL,
     attack_ids TEXT NOT NULL, atlas_ids TEXT NOT NULL, owasp_ids TEXT NOT NULL, status TEXT NOT NULL, problems TEXT NOT NULL, field_map TEXT NOT NULL DEFAULT '{}',
     version INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE wse_connectors (
     id TEXT PRIMARY KEY, kind TEXT NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL, config TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
     status TEXT NOT NULL DEFAULT 'new', last_error TEXT, last_sync INTEGER, cursor TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE wse_identity_users (
     provider_id TEXT NOT NULL, idp_id TEXT NOT NULL, email TEXT NOT NULL, display_name TEXT NOT NULL, manager_id TEXT, groups TEXT NOT NULL,
     active INTEGER NOT NULL, account_kind TEXT NOT NULL, risk_level TEXT, last_sync INTEGER NOT NULL, PRIMARY KEY (provider_id, idp_id)
   );
   CREATE INDEX ix_wse_idu_email ON wse_identity_users(email);
   CREATE TABLE wse_identity_signals (
     signal_id TEXT PRIMARY KEY, provider_id TEXT NOT NULL, idp_user_id TEXT NOT NULL, email TEXT, kind TEXT NOT NULL, outcome TEXT NOT NULL,
     risk_level TEXT NOT NULL, ip TEXT, country TEXT, app TEXT, at INTEGER NOT NULL
   );
   CREATE INDEX ix_wse_ids_email ON wse_identity_signals(email, at);
   CREATE TABLE wse_routing_rules (
     id TEXT PRIMARY KEY, name TEXT NOT NULL, match TEXT NOT NULL, channel_ids TEXT NOT NULL, digest INTEGER NOT NULL DEFAULT 0,
     enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, created_by TEXT NOT NULL
   );
   CREATE TABLE wse_deliveries (
     id TEXT PRIMARY KEY, alert_id TEXT NOT NULL, channel_id TEXT NOT NULL, status TEXT NOT NULL, external_ref TEXT, attempts INTEGER NOT NULL DEFAULT 0,
     last_error TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, message TEXT, severity TEXT, next_attempt INTEGER NOT NULL DEFAULT 0, UNIQUE (alert_id, channel_id)
   );
   CREATE INDEX ix_wse_deliveries_ts ON wse_deliveries(created_at);
   CREATE TABLE wse_approval_tokens (
     token_id TEXT PRIMARY KEY, approval_id TEXT NOT NULL, action TEXT NOT NULL, approvers TEXT NOT NULL, expires_at INTEGER NOT NULL,
     used_at INTEGER, used_by TEXT
   );
   CREATE INDEX ix_wse_tokens_approval ON wse_approval_tokens(approval_id);
   CREATE TABLE wse_posture_snapshots (
     id INTEGER PRIMARY KEY, scope TEXT NOT NULL, score REAL, factors TEXT NOT NULL, computed_at INTEGER NOT NULL, weights_version INTEGER NOT NULL
   );
   CREATE INDEX ix_wse_posture ON wse_posture_snapshots(scope, computed_at);
   CREATE TABLE wse_label_mappings (
     source TEXT NOT NULL, external_label_id TEXT NOT NULL, external_name TEXT NOT NULL, classification TEXT NOT NULL,
     created_at INTEGER NOT NULL, created_by TEXT NOT NULL, PRIMARY KEY (source, external_label_id)
   );
   CREATE TABLE wse_inventory_items (
     device_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, vendor TEXT, version TEXT, category TEXT NOT NULL, ai TEXT NOT NULL,
     approval TEXT NOT NULL DEFAULT 'unreviewed', path TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY (device_id, kind, name)
   );
   CREATE TABLE wse_mdm_devices (
     device_key TEXT PRIMARY KEY, connector_id TEXT NOT NULL, mdm_id TEXT NOT NULL, serial TEXT, hostname TEXT NOT NULL, os TEXT NOT NULL, os_version TEXT NOT NULL,
     owner_email TEXT, compliant INTEGER, managed INTEGER NOT NULL, last_check_in INTEGER, synced_at INTEGER NOT NULL
   );
   CREATE TABLE wse_workloads (
     workload_id TEXT PRIMARY KEY, kind TEXT NOT NULL, provider TEXT NOT NULL, repo TEXT, namespace TEXT, image_digest TEXT, run_id TEXT,
     started_at INTEGER NOT NULL, last_seen INTEGER NOT NULL
   );
   ALTER TABLE sessions ADD COLUMN user_id TEXT;
   ALTER TABLE sessions ADD COLUMN agent_account TEXT;
   ALTER TABLE sessions ADD COLUMN account_type TEXT;`,
  // ---------- end WS-E ----------
  // ===== WS-I (items 29, 36): compliance evidence packs, rule marketplace. Tables are prefixed ws_i_; Appended after the WS-A..WS-E blocks (M1-M5). =====
  `CREATE TABLE ws_i_evidence_packs (
     pack_id TEXT PRIMARY KEY, framework TEXT NOT NULL, period_from INTEGER NOT NULL, period_to INTEGER NOT NULL, mode TEXT NOT NULL,
     pseudonymised INTEGER NOT NULL, status TEXT NOT NULL, error TEXT, generated_at INTEGER NOT NULL, generated_by TEXT NOT NULL,
     files_manifest TEXT NOT NULL, manifest_sha256 TEXT, key_id TEXT, bytes INTEGER NOT NULL DEFAULT 0
   );
   CREATE TABLE ws_i_compliance_status (
     framework TEXT NOT NULL, day TEXT NOT NULL, control_id TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL, recorded_at INTEGER NOT NULL,
     PRIMARY KEY (framework, day, control_id)
   );
   CREATE TABLE ws_i_marketplace_items (
     item_id TEXT PRIMARY KEY, pack_id TEXT NOT NULL, item_ref TEXT NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
     author TEXT NOT NULL, key_id TEXT NOT NULL, sha256 TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL,
     installed_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, content TEXT
   );
   CREATE INDEX ix_ws_i_items_pack ON ws_i_marketplace_items(pack_id);
   CREATE TABLE ws_i_pack_seen (pack_id TEXT PRIMARY KEY, max_version TEXT NOT NULL, key_id TEXT NOT NULL, updated_at INTEGER NOT NULL);
   CREATE TABLE ws_i_pack_revocations (
     pack_id TEXT NOT NULL, version TEXT NOT NULL, reason TEXT NOT NULL, key_id TEXT NOT NULL, seen_at INTEGER NOT NULL, PRIMARY KEY (pack_id, version)
   );
   CREATE TABLE ws_i_pack_index (id INTEGER PRIMARY KEY CHECK (id = 1), fetched_at INTEGER NOT NULL, source TEXT NOT NULL, key_id TEXT NOT NULL, sha256 TEXT NOT NULL, body TEXT NOT NULL);`,
  // ---- WS-H (WSH-28): detail the sensor reports for extensions and mail ----
  `ALTER TABLE sensor_browser_extensions ADD COLUMN name TEXT;
   ALTER TABLE sensor_browser_extensions ADD COLUMN install_source TEXT NOT NULL DEFAULT 'unknown';
   ALTER TABLE sensor_browser_extensions ADD COLUMN publisher_verified INTEGER NOT NULL DEFAULT 1;
   ALTER TABLE sensor_browser_extensions ADD COLUMN recent_owner_change INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE sensor_browser_extensions ADD COLUMN threat_intel_hit INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE sensor_browser_extensions ADD COLUMN sends_page_content_to_ai INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE sensor_mail_verdicts ADD COLUMN target_user TEXT;
   ALTER TABLE sensor_mail_verdicts ADD COLUMN banner TEXT;`,
  // item 3: approval escalation tier (0 = first approver)
  `ALTER TABLE approvals ADD COLUMN escalation_level INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE approvals ADD COLUMN approvers TEXT NOT NULL DEFAULT '[]';
   ALTER TABLE approvals ADD COLUMN asked_info TEXT NOT NULL DEFAULT '[]';`,
];

export interface EventQuery {
  from?: number;
  to?: number;
  agent_id?: string;
  agent_type?: string;
  session_id?: string;
  types?: string[];
  sources?: string[];
  min_severity?: Severity;
  search?: string;
  correlation_id?: string;
  limit?: number;
  offset?: number;
  order?: 'asc' | 'desc';
}

export type StoredDetection = Detection;
export type AgentRow = AgentRecord & { risk_score: number; session_count?: number; meta: Record<string, any> };
export type SessionRow = SessionRecord & { risk: any };

export interface AlertRow {
  alert_id: string; dedup_key: string; incident_id: string; first_ts: number; last_ts: number; count: number;
  rule_id: string; title: string; severity: Severity; agent_id: string; agent_type: string; session_id: string | null;
  detection_id: string; status: 'open' | 'acknowledged' | 'suppressed'; acked_at: number | null;
}

type Row = Record<string, any>;

export class Store {
  private _db: DatabaseSync;
  private closed = false;
  /** The connection. After close() any use throws a clear error instead of failing deep inside SQLite. */
  get db(): DatabaseSync {
    if (this.closed) throw new Error('store is closed');
    return this._db;
  }
  private stmts = new Map<string, StatementSync>();

  readonly path: string;

  constructor(path: string) {
    this.path = path;
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
    const fresh = path === ':memory:' || !existsSync(path);
    this._db = new DatabaseSync(path);
    if (fresh && path !== ':memory:') {
      try { chmodSync(path, 0o600); } catch { /* best effort */ }
    }
    try {
      this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=3000; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; PRAGMA mmap_size=268435456;`);
      this.migrate();
    } catch (e) {
      this.db.close(); // release the file handle so a corrupt file can be moved aside
      throw e;
    }
  }

  private migrate() {
    const v = Number((this.db.prepare('PRAGMA user_version').get() as Row).user_version);
    for (let i = v; i < MIGRATIONS.length; i++) {
      this.db.exec('BEGIN');
      try {
        this.db.exec(MIGRATIONS[i]!);
        this.db.exec(`PRAGMA user_version=${i + 1}`);
        this.db.exec('COMMIT');
      } catch (e) {
        this.db.exec('ROLLBACK');
        throw e;
      }
    }
  }

  private st(sql: string) {
    let s = this.stmts.get(sql);
    if (!s) this.stmts.set(sql, (s = this.db.prepare(sql)));
    return s;
  }

  private inTx = false;

  /** Runs fn in a transaction; nested calls join the outer transaction. */
  tx<T>(fn: () => T): T {
    if (this.inTx) return fn();
    this.inTx = true;
    this.db.exec('BEGIN');
    try {
      const r = fn();
      this.db.exec('COMMIT');
      return r;
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    } finally {
      this.inTx = false;
    }
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.stmts.clear();
    this._db.close();
  }

  // ---------- events ----------
  insertEvents(events: (AgentEvent & { summary?: string })[]) {
    const s = this.st(`INSERT OR IGNORE INTO events (event_id,event_version,ts,host_id,agent_id,agent_type,agent_version,session_id,pid,ppid,workspace,event_type,source,fidelity,severity,duration_ms,risk_score,correlation_id,trace_id,span_id,parent_span_id,labels,summary,tool,payload,tenant_id,device_id,user_id,classification,decision,attack) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
    this.tx(() => {
      for (const e of events) {
        s.run(
          e.event_id, e.event_version, e.timestamp, e.host_id, e.agent_id, e.agent_type, e.agent_version, e.session_id,
          e.process_id, e.parent_process_id, e.workspace, e.event_type, e.source, e.fidelity, severityRank(e.severity),
          e.duration_ms, e.risk_score, e.correlation_id, e.trace_id, e.span_id, e.parent_span_id,
          JSON.stringify(e.security_labels), e.summary ?? null, typeof e.payload.tool_name === 'string' ? e.payload.tool_name.slice(0, 200) : null, JSON.stringify(e.payload),
          e.tenant_id, e.device_id, e.user_id, e.classification, e.decision, e.attack.length ? JSON.stringify(e.attack) : null,
        );
      }
    });
  }

  private eventWhere(q: EventQuery) {
    const w: string[] = [];
    const p: (string | number)[] = [];
    if (q.from != null) { w.push('ts >= ?'); p.push(q.from); }
    if (q.to != null) { w.push('ts <= ?'); p.push(q.to); }
    if (q.agent_id) { w.push('agent_id = ?'); p.push(q.agent_id); }
    if (q.agent_type) { w.push('agent_type = ?'); p.push(q.agent_type); }
    if (q.session_id) { w.push('session_id = ?'); p.push(q.session_id); }
    if (q.correlation_id) { w.push('correlation_id = ?'); p.push(q.correlation_id); }
    if (q.types?.length) { w.push(`event_type IN (${q.types.map(() => '?').join(',')})`); p.push(...q.types); }
    if (q.sources?.length) { w.push(`source IN (${q.sources.map(() => '?').join(',')})`); p.push(...q.sources); }
    if (q.min_severity) { w.push('severity >= ?'); p.push(severityRank(q.min_severity)); }
    if (q.search) {
      // ponytail: LIKE scan over summary within the indexed time/type window; add FTS5 table if search gets slow on >10M rows
      w.push(`(summary LIKE ? ESCAPE '\\' OR event_type LIKE ? ESCAPE '\\')`);
      const like = `%${q.search.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
      p.push(like, like);
    }
    return { where: w.length ? `WHERE ${w.join(' AND ')}` : '', params: p };
  }

  queryEvents(q: EventQuery) {
    const { where, params } = this.eventWhere(q);
    const limit = Math.min(Math.max(q.limit ?? 200, 1), 5000);
    const order = q.order === 'asc' ? 'ASC' : 'DESC';
    const rows = this.db.prepare(`SELECT * FROM events ${where} ORDER BY ts ${order}, id ${order} LIMIT ? OFFSET ?`)
      .all(...params, limit, Math.max(0, q.offset ?? 0)) as Row[];
    return rows.map(rowToEvent);
  }

  countEvents(q: EventQuery): number {
    const { where, params } = this.eventWhere(q);
    return Number((this.db.prepare(`SELECT COUNT(*) c FROM events ${where}`).get(...params) as Row).c);
  }

  getEvent(id: string) {
    const r = this.st('SELECT * FROM events WHERE event_id=?').get(id) as Row | undefined;
    return r ? rowToEvent(r) : null;
  }

  // ---------- agents & sessions ----------
  upsertAgent(a: AgentRecord & { meta?: Record<string, unknown> }) {
    this.st(`INSERT INTO agents (agent_id,agent_type,display_name,version,runtime,executable,first_seen,last_seen,trust,installed,running,meta)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
             ON CONFLICT(agent_id) DO UPDATE SET display_name=excluded.display_name, version=COALESCE(excluded.version,version),
               runtime=excluded.runtime, executable=COALESCE(excluded.executable,executable), last_seen=MAX(last_seen,excluded.last_seen),
               installed=MAX(installed,excluded.installed), running=excluded.running,
               meta=CASE WHEN excluded.meta='{}' THEN meta ELSE excluded.meta END`)
      .run(a.agent_id, a.agent_type, a.display_name, a.version, a.runtime, a.executable, a.first_seen, a.last_seen,
        a.trust, a.installed ? 1 : 0, a.running ? 1 : 0, JSON.stringify(a.meta ?? {}));
  }

  setAgentRunning(agentId: string, running: boolean) {
    this.st('UPDATE agents SET running=? WHERE agent_id=?').run(running ? 1 : 0, agentId);
  }

  setAgentTrust(agentId: string, trust: AgentRecord['trust']) {
    this.st('UPDATE agents SET trust=? WHERE agent_id=?').run(trust, agentId);
  }

  setAgentRisk(agentId: string, risk: number) {
    this.st('UPDATE agents SET risk_score=? WHERE agent_id=?').run(risk, agentId);
  }

  listAgents(): AgentRow[] {
    return (this.st(`SELECT a.*, (SELECT COUNT(*) FROM sessions s WHERE s.agent_id=a.agent_id) session_count
                     FROM agents a ORDER BY running DESC, last_seen DESC`).all() as Row[])
      .map((r) => ({ ...r, installed: !!r.installed, running: !!r.running, meta: JSON.parse(r.meta) }) as AgentRow);
  }

  getAgent(id: string): AgentRow | null {
    const r = this.st('SELECT * FROM agents WHERE agent_id=?').get(id) as Row | undefined;
    return r ? ({ ...r, installed: !!r.installed, running: !!r.running, meta: JSON.parse(r.meta) } as AgentRow) : null;
  }

  touchSession(s: Omit<SessionRecord, 'event_count' | 'risk_score' | 'ended_at'>, events = 1) {
    this.st(`INSERT INTO sessions (session_id,agent_id,agent_type,pid,workspace,user,started_at,last_activity,event_count)
             VALUES (?,?,?,?,?,?,?,?,?)
             ON CONFLICT(session_id) DO UPDATE SET last_activity=MAX(last_activity,excluded.last_activity),
               event_count=event_count+excluded.event_count, pid=COALESCE(pid,excluded.pid),
               workspace=COALESCE(workspace,excluded.workspace), user=COALESCE(user,excluded.user),
               started_at=MIN(started_at,excluded.started_at)`)
      .run(s.session_id, s.agent_id, s.agent_type, s.process_id, s.workspace, s.user, s.started_at, s.last_activity, events);
  }

  endSession(id: string, ts: number) {
    this.st('UPDATE sessions SET ended_at=? WHERE session_id=? AND ended_at IS NULL').run(ts, id);
  }

  setSessionRisk(id: string, score: number, explanation: unknown) {
    this.st('UPDATE sessions SET risk_score=?, risk=? WHERE session_id=?').run(score, JSON.stringify(explanation), id);
  }

  listSessions(q: { agent_id?: string; active_since?: number; limit?: number } = {}): SessionRow[] {
    const w: string[] = [];
    const p: (string | number)[] = [];
    if (q.agent_id) { w.push('agent_id=?'); p.push(q.agent_id); }
    if (q.active_since) { w.push('last_activity>=?'); p.push(q.active_since); }
    return (this.db.prepare(`SELECT * FROM sessions ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY last_activity DESC LIMIT ?`)
      .all(...p, Math.min(q.limit ?? 500, 5000)) as Row[]).map((r) => ({ ...r, risk: JSON.parse(r.risk) }) as SessionRow);
  }

  getSession(id: string): SessionRow | null {
    const r = this.st('SELECT * FROM sessions WHERE session_id=?').get(id) as Row | undefined;
    return r ? ({ ...r, risk: JSON.parse(r.risk) } as SessionRow) : null;
  }

  // ---------- detections & alerts ----------
  insertDetection(d: Detection) {
    this.st(`INSERT OR IGNORE INTO detections VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      d.detection_id, d.timestamp, d.rule_id, d.rule_name, d.agent_id, d.agent_type, d.session_id, d.event_id,
      d.classification, d.dimension, severityRank(d.severity), d.confidence, d.reason, JSON.stringify(d.evidence),
      d.recommended_action, JSON.stringify(d.related_event_ids),
    );
  }

  queryDetections(q: { from?: number; session_id?: string; agent_id?: string; min_severity?: Severity; limit?: number } = {}): Detection[] {
    const w: string[] = [];
    const p: (string | number)[] = [];
    if (q.from) { w.push('ts>=?'); p.push(q.from); }
    if (q.session_id) { w.push('session_id=?'); p.push(q.session_id); }
    if (q.agent_id) { w.push('agent_id=?'); p.push(q.agent_id); }
    if (q.min_severity) { w.push('severity>=?'); p.push(severityRank(q.min_severity)); }
    return (this.db.prepare(`SELECT * FROM detections ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY ts DESC LIMIT ?`)
      .all(...p, Math.min(q.limit ?? 500, 10000)) as Row[]).map(rowToDetection);
  }

  /** When a session first touched a confidential and a restricted file (item 16 risk multiplier). */
  sensitiveReads(sessionId: string): { classification: 'confidential' | 'restricted'; ts: number }[] {
    return this.st(`SELECT classification, MIN(ts) AS ts FROM events WHERE session_id=? AND classification IN ('confidential','restricted')
      AND event_type IN ('file_read','file_modified','file_created','file_deleted','directory_access') GROUP BY classification`)
      .all(sessionId) as { classification: 'confidential' | 'restricted'; ts: number }[];
  }

  findOpenAlert(dedupKey: string, since: number) {
    const r = this.st(`SELECT * FROM alerts WHERE dedup_key=? AND last_ts>=? ORDER BY last_ts DESC LIMIT 1`).get(dedupKey, since) as Row | undefined;
    return r ? rowToAlert(r) : null;
  }

  recentIncident(sessionOrAgent: string, since: number) {
    const r = this.st(`SELECT incident_id FROM alerts WHERE COALESCE(session_id, agent_id)=? AND last_ts>=? ORDER BY last_ts DESC LIMIT 1`)
      .get(sessionOrAgent, since) as Row | undefined;
    return r?.incident_id as string | undefined;
  }

  insertAlert(a: AlertRow) {
    this.st(`INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      a.alert_id, a.dedup_key, a.incident_id, a.first_ts, a.last_ts, a.count, a.rule_id, a.title, severityRank(a.severity),
      a.agent_id, a.agent_type, a.session_id, a.detection_id, a.status, a.acked_at,
    );
  }

  bumpAlert(alertId: string, ts: number, detectionId: string) {
    this.st(`UPDATE alerts SET count=count+1, last_ts=?, detection_id=? WHERE alert_id=?`).run(ts, detectionId, alertId);
  }

  setAlertStatus(alertId: string, status: AlertRow['status']) {
    this.st(`UPDATE alerts SET status=?, acked_at=CASE WHEN ?='acknowledged' THEN ? ELSE acked_at END WHERE alert_id=?`)
      .run(status, status, Date.now(), alertId);
  }

  getAlert(alertId: string): AlertRow | null {
    const r = this.st('SELECT * FROM alerts WHERE alert_id=?').get(alertId) as Row | undefined;
    return r ? rowToAlert(r) : null;
  }

  listAlerts(q: { status?: string; limit?: number; from?: number } = {}) {
    const w: string[] = [];
    const p: (string | number)[] = [];
    if (q.status) { w.push('status=?'); p.push(q.status); }
    if (q.from) { w.push('last_ts>=?'); p.push(q.from); }
    return (this.db.prepare(`SELECT * FROM alerts ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY last_ts DESC LIMIT ?`)
      .all(...p, Math.min(q.limit ?? 500, 5000)) as Row[]).map(rowToAlert);
  }

  countAlerts(status: string, from: number) {
    return Number((this.st('SELECT COUNT(*) c FROM alerts WHERE status=? AND last_ts>=?').get(status, from) as Row).c);
  }

  // ---------- inventory & baselines ----------
  putInventory(kind: string, id: string, data: unknown) {
    this.st(`INSERT INTO inventory VALUES (?,?,?,?) ON CONFLICT(kind,id) DO UPDATE SET updated=excluded.updated, data=excluded.data`)
      .run(kind, id, Date.now(), JSON.stringify(data));
  }

  listInventory(kind: string) {
    return (this.st('SELECT * FROM inventory WHERE kind=? ORDER BY id').all(kind) as Row[]).map((r) => ({ id: r.id, updated: r.updated, ...JSON.parse(r.data) }));
  }

  getBaseline(agentType: string, metric: string) {
    return this.st('SELECT mean, var, n FROM baselines WHERE agent_type=? AND metric=?').get(agentType, metric) as { mean: number; var: number; n: number } | undefined;
  }

  putBaseline(agentType: string, metric: string, b: { mean: number; var: number; n: number }) {
    this.st(`INSERT INTO baselines VALUES (?,?,?,?,?) ON CONFLICT(agent_type,metric) DO UPDATE SET mean=excluded.mean, var=excluded.var, n=excluded.n`)
      .run(agentType, metric, b.mean, b.var, b.n);
  }

  // ---------- analytics ----------
  timeseries(from: number, to: number, bucketMs: number, groupBy: 'event_type' | 'agent_type' | 'severity' | null = null, types?: string[]) {
    const g = groupBy ?? `'all'`;
    const typeFilter = types?.length ? `AND event_type IN (${types.map(() => '?').join(',')})` : '';
    return this.db.prepare(`SELECT CAST(ts / ? AS INTEGER) * ? AS bucket, ${g} AS series, COUNT(*) AS n FROM events
                            WHERE ts BETWEEN ? AND ? ${typeFilter} GROUP BY bucket, series ORDER BY bucket`)
      .all(bucketMs, bucketMs, from, to, ...(types ?? [])) as { bucket: number; series: string | number; n: number }[];
  }

  countBy(field: 'event_type' | 'agent_type' | 'agent_id' | 'source' | 'workspace' | 'severity' | 'session_id' | 'tool', from: number, to: number, types?: string[], limit = 20) {
    const typeFilter = types?.length ? `AND event_type IN (${types.map(() => '?').join(',')})` : '';
    return this.db.prepare(`SELECT ${field} AS key, COUNT(*) AS n FROM events WHERE ts BETWEEN ? AND ? AND ${field} IS NOT NULL ${typeFilter}
                            GROUP BY key ORDER BY n DESC LIMIT ?`).all(from, to, ...(types ?? []), limit) as { key: string; n: number }[];
  }

  topSummaries(types: string[], from: number, to: number, limit = 15) {
    return this.db.prepare(`SELECT summary AS key, COUNT(*) AS n, MAX(risk_score) AS risk FROM events
                            WHERE ts BETWEEN ? AND ? AND event_type IN (${types.map(() => '?').join(',')}) AND summary IS NOT NULL
                            GROUP BY summary ORDER BY n DESC LIMIT ?`).all(from, to, ...types, limit) as { key: string; n: number; risk: number }[];
  }

  detectionCounts(from: number) {
    return this.db.prepare(`SELECT severity, dimension, rule_id, rule_name, COUNT(*) n FROM detections WHERE ts>=? GROUP BY severity, dimension, rule_id ORDER BY n DESC`)
      .all(from) as { severity: number; dimension: string; rule_id: string; rule_name: string; n: number }[];
  }

  hourOfWeek(from: number) {
    // SQLite strftime works in UTC; renderer shifts by local offset.
    return this.db.prepare(`SELECT CAST(strftime('%w', ts/1000, 'unixepoch') AS INTEGER) dow, CAST(strftime('%H', ts/1000, 'unixepoch') AS INTEGER) hour, COUNT(*) n
                            FROM events WHERE ts>=? GROUP BY dow, hour`).all(from) as { dow: number; hour: number; n: number }[];
  }

  // ---------- maintenance ----------
  applyRetention(days: number, maxEvents: number) {
    const cutoff = Date.now() - days * 86400_000;
    const del = this.tx(() => {
      const a = Number(this.st('DELETE FROM events WHERE ts < ?').run(cutoff).changes);
      this.st('DELETE FROM detections WHERE ts < ?').run(cutoff);
      this.st(`DELETE FROM alerts WHERE last_ts < ? AND status != 'open'`).run(cutoff);
      this.st('DELETE FROM sessions WHERE last_activity < ?').run(cutoff);
      const total = Number((this.st('SELECT COUNT(*) c FROM events').get() as Row).c);
      let b = 0;
      if (total > maxEvents) {
        const edge = this.st('SELECT ts FROM events ORDER BY ts DESC LIMIT 1 OFFSET ?').get(maxEvents) as Row | undefined;
        if (edge) b = Number(this.st('DELETE FROM events WHERE ts <= ?').run(edge.ts).changes);
      }
      return a + b;
    });
    if (del > 0) this.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    return del;
  }

  integrityCheck(): { ok: boolean; detail: string } {
    const rows = this.db.prepare('PRAGMA quick_check').all() as Row[];
    const detail = rows.map((r) => Object.values(r)[0]).join('; ');
    return { ok: detail === 'ok', detail };
  }

  stats() {
    const one = (sql: string) => Number(Object.values(this.db.prepare(sql).get() as Row)[0]);
    const pageCount = one('PRAGMA page_count');
    const pageSize = one('PRAGMA page_size');
    return {
      events: one('SELECT COUNT(*) FROM events'),
      sessions: one('SELECT COUNT(*) FROM sessions'),
      agents: one('SELECT COUNT(*) FROM agents'),
      detections: one('SELECT COUNT(*) FROM detections'),
      alerts: one('SELECT COUNT(*) FROM alerts'),
      size_mb: Math.round(((pageCount * pageSize) / 1048576) * 10) / 10,
    };
  }

  *iterateEvents(q: EventQuery): Generator<AgentEvent> {
    const { where, params } = this.eventWhere(q);
    for (const r of this.db.prepare(`SELECT * FROM events ${where} ORDER BY ts ASC, id ASC`).iterate(...params)) yield rowToEvent(r as Row);
  }
}

export function rowToEvent(r: Row): AgentEvent & { summary: string | null } {
  const e = upgradeEvent({
    event_id: r.event_id, event_version: r.event_version, timestamp: r.ts, host_id: r.host_id ?? '',
    agent_id: r.agent_id, agent_type: r.agent_type, agent_version: r.agent_version, session_id: r.session_id,
    process_id: r.pid, parent_process_id: r.ppid, workspace: r.workspace, event_type: r.event_type, source: r.source,
    fidelity: r.fidelity, severity: SEVERITIES[r.severity] ?? 'INFO', duration_ms: r.duration_ms, payload: JSON.parse(r.payload),
    correlation_id: r.correlation_id, trace_id: r.trace_id, span_id: r.span_id, parent_span_id: r.parent_span_id,
    risk_score: r.risk_score, security_labels: JSON.parse(r.labels),
    ...(r.event_version >= 2 ? {
      tenant_id: r.tenant_id, device_id: r.device_id, user_id: r.user_id, classification: r.classification,
      decision: r.decision ?? 'none', attack: r.attack ? JSON.parse(r.attack) : [],
    } : {}),
  });
  return { ...e, summary: r.summary ?? null };
}

function rowToDetection(r: Row): Detection {
  return {
    detection_id: r.detection_id, timestamp: r.ts, rule_id: r.rule_id, rule_name: r.rule_name, agent_id: r.agent_id,
    agent_type: r.agent_type, session_id: r.session_id, event_id: r.event_id, classification: r.classification,
    dimension: r.dimension, severity: SEVERITIES[r.severity] ?? 'INFO', confidence: r.confidence, reason: r.reason,
    evidence: JSON.parse(r.evidence), recommended_action: r.recommended_action, related_event_ids: JSON.parse(r.related),
  };
}

function rowToAlert(r: Row): AlertRow {
  return { ...(r as AlertRow), severity: SEVERITIES[r.severity] ?? 'INFO' };
}
