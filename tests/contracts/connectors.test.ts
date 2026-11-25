import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EVENT_TYPES } from '../../src/core/schema.ts';
import {
  vaultConfigSchema, siemConfigSchema, idpConfigSchema, mdmConfigSchema, channelConfigSchema, mailConfigSchema, ocsfRecordSchema, OCSF_CLASS_FOR_EVENT, OCSF_CLASSES,
  OCSF_SEVERITY, alertMessageSchema, approvalCardSchema, callbackResultSchema, mailMessageMetaSchema, idpUserSchema, identitySignalSchema, mdmDeviceSchema,
  VAULT_TYPES, SIEM_TYPES, IDP_TYPES, MDM_TYPES, CHANNEL_TYPES, MAIL_TYPES,
  type VaultConnector, type SecretValue, type InteractiveChannel, type MailConnector,
} from '../../src/contracts/connectors.ts';

const H = 'a'.repeat(64);
const F = { min_severity: 'HIGH' };

const CONFIGS: [string, { safeParse: (v: unknown) => { success: boolean } }, readonly string[], Record<string, unknown>[]][] = [
  ['vault', vaultConfigSchema, VAULT_TYPES, [
    { type: 'hashicorp_vault', display_name: 'Vault', address: 'https://vault.corp:8200', namespace: null, auth_method: 'approle', mount: 'kv', engine: 'kv2', role: null, credential_ref: 'keychain:cortextrace/vault-approle' },
    { type: 'aws_secrets_manager', display_name: 'AWS', region: 'eu-west-1', auth_method: 'iam_role', role_arn: 'arn:aws:iam::1:role/x', profile: null },
    { type: 'aws_sts', display_name: 'STS', region: 'ap-south-1', auth_method: 'sso_profile', role_arn: 'arn:aws:iam::1:role/x', profile: 'dev' },
    { type: 'azure_key_vault', display_name: 'AKV', vault_url: 'https://kv.vault.azure.net', auth_method: 'managed_identity', tenant_id: null, client_id: null, credential_ref: null },
    { type: 'gcp_secret_manager', display_name: 'GSM', project_id: 'p', auth_method: 'workload_identity', credential_ref: null },
    { type: 'onepassword', display_name: '1P', mode: 'connect', connect_url: 'https://op.corp', credential_ref: 'kms:tenant/op' },
    { type: 'os_keychain', display_name: 'Keychain', service_prefix: 'cortextrace' },
  ]],
  ['siem', siemConfigSchema, SIEM_TYPES, [
    { type: 'splunk_hec', url: 'https://splunk:8088', index: null, credential_ref: 'kms:hec', filters: F },
    { type: 'sentinel', dce_url: 'https://dce.ingest.monitor.azure.com', dcr_immutable_id: 'dcr-1', stream_name: 'Custom-Ct', tenant_id: 't', client_id: 'c', credential_ref: 'kms:s', filters: F },
    { type: 'elastic', url: 'https://es:9200', index: 'ct', credential_ref: 'kms:e', filters: F },
    { type: 'google_secops', region: 'eu', customer_id: 'c', credential_ref: 'kms:g', filters: F },
    { type: 'syslog', host: 'siem.corp', port: 6514, transport: 'tls', ca_ref: null, filters: F },
    { type: 'kafka', brokers: ['k1:9093'], topic: 'ct', sasl: 'mtls', credential_ref: 'kms:k', filters: F },
    { type: 'security_lake', bucket: 'b', region: 'us-east-1', role_arn: 'arn:aws:iam::1:role/x', filters: F },
    { type: 'webhook', url: 'https://hooks.corp/ct', hmac_ref: 'kms:w', filters: F },
  ]],
  ['idp', idpConfigSchema, IDP_TYPES, [
    { type: 'okta', org_url: 'https://acme.okta.com', client_id: 'c', credential_ref: 'kms:okta' },
    { type: 'entra_id', tenant_id: 't', client_id: 'c', credential_ref: 'kms:entra', write_scopes: true },
    { type: 'google_workspace', customer_id: 'C01', admin_email: 'admin@acme.com', credential_ref: 'kms:gw' },
  ]],
  ['mdm', mdmConfigSchema, MDM_TYPES, [
    { type: 'intune', tenant_id: 't', client_id: 'c', credential_ref: 'kms:i' },
    { type: 'jamf', url: 'https://acme.jamfcloud.com', client_id: 'c', credential_ref: 'kms:j' },
    { type: 'kandji', api_url: 'https://acme.api.kandji.io', credential_ref: 'kms:k' },
  ]],
  ['channel', channelConfigSchema, CHANNEL_TYPES, [
    { type: 'jira', base_url: 'https://acme.atlassian.net', project_key: 'SEC', issue_type: 'Bug', credential_ref: 'kms:j', webhook_secret_ref: 'kms:jw' },
    { type: 'servicenow', instance_url: 'https://acme.service-now.com', table: 'incident', assignment_group: null, credential_ref: 'kms:s', webhook_secret_ref: 'kms:sw' },
    { type: 'pagerduty', routing_key_ref: 'kms:pd' },
    { type: 'opsgenie', region: 'eu', credential_ref: 'kms:og' },
    { type: 'slack', team_id: 'T1', channel_id: 'C1', bot_token_ref: 'kms:sb', signing_secret_ref: 'kms:ss' },
    { type: 'teams', tenant_id: 't', app_id: 'a', credential_ref: 'kms:t', conversation_ref: 'conv' },
    { type: 'google_chat', space: 'spaces/x', credential_ref: 'kms:gc' },
    { type: 'email', smtp_host: 'smtp.corp', smtp_port: 587, starttls: true, from: 'ct@acme.com', to: ['sec@acme.com'], credential_ref: null },
  ]],
  ['mail', mailConfigSchema, MAIL_TYPES, [
    { type: 'm365', tenant_id: 't', client_id: 'c', credential_ref: 'kms:m' },
    { type: 'google_workspace', customer_id: 'C01', admin_email: 'admin@acme.com', credential_ref: 'kms:g' },
  ]],
];

test('contract 6: every connector type has a config schema that accepts a valid config and refuses inline credentials', () => {
  for (const [kind, schema, types, fixtures] of CONFIGS) {
    assert.deepEqual(fixtures.map((f) => f.type).sort(), [...types].sort(), `${kind}: one fixture per type`);
    for (const f of fixtures) {
      assert.ok(schema.safeParse(f).success, `${kind}.${f.type} valid`);
      assert.ok(!schema.safeParse({ ...f, password: 'hunter2' }).success, `${kind}.${f.type}: strict, no inline secret field`);
      const refKey = Object.keys(f).find((k) => k.endsWith('_ref') && typeof f[k] === 'string');
      if (refKey) assert.ok(!schema.safeParse({ ...f, [refKey]: 'hvs.CAESIJ-real-token' }).success, `${kind}.${f.type}: ${refKey} must be a reference`);
    }
    assert.ok(!schema.safeParse({ type: 'made_up' }).success, `${kind}: unknown type`);
  }
  const http = CONFIGS[0]![3][0]!;
  assert.ok(!vaultConfigSchema.safeParse({ ...http, address: 'http://vault:8200' }).success, 'https only');
  assert.ok(!channelConfigSchema.safeParse({ type: 'email', smtp_host: 'h', smtp_port: 25, starttls: false, from: 'a@b.co', to: ['c@d.co'], credential_ref: null }).success, 'STARTTLS required');
});

test('contract 6: OCSF 1.3 mapping covers every event type and severity', () => {
  for (const t of EVENT_TYPES) assert.ok(OCSF_CLASSES[OCSF_CLASS_FOR_EVENT[t]], t);
  assert.deepEqual(Object.values(OCSF_SEVERITY), [1, 2, 3, 4, 5]);
  const rec = { class_uid: 1007, category_uid: 1, activity_id: 1, type_uid: 100701, time: 1, severity_id: 1, metadata: { version: '1.3.0', uid: 'e1', product: { name: 'Cortextrace', vendor_name: 'Cortextrace' } }, process: { pid: 1 }, unmapped: { 'cortextrace.risk_score': 5 } };
  assert.ok(ocsfRecordSchema.safeParse(rec).success);
  assert.ok(!ocsfRecordSchema.safeParse({ ...rec, unmapped: { risk_score: 5 } }).success, 'unmapped keys carry the cortextrace. prefix');
  assert.ok(!ocsfRecordSchema.safeParse({ ...rec, metadata: { ...rec.metadata, version: '1.1.0' } }).success);
});

test('contract 6: message and record schemas keep content out (hashes and domains only)', () => {
  const msg = { alert_id: 'a', incident_id: null, severity: 'HIGH', title: 't', what: 'w', why: 'y', next: 'n', console_url: 'https://fleet/x', tags: [] };
  assert.ok(alertMessageSchema.safeParse(msg).success);
  assert.ok(!alertMessageSchema.safeParse({ ...msg, command: 'export AWS_SECRET=...' }).success);
  const card = { approval_id: 'a', severity: 'HIGH', agent: 'claude-code', user: null, device: 'd', action: 'npm publish', what: 'w', why: 'y', expires_at: 1, action_tokens: { approve: 'x'.repeat(40), deny: 'y'.repeat(40) } };
  assert.ok(approvalCardSchema.safeParse(card).success);
  assert.ok(callbackResultSchema.safeParse({ action: 'approve', target_id: 'a', external_actor_id: 'U1', token_id: 't', reason: null, external_ref: null }).success);
  const mail = { message_id_sha256: H, mailbox: 'u@acme.com', sender_domain: 'x.io', recipient_domains: ['acme.com'], subject_sha256: H, received_at: 1, direction: 'inbound', auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' }, attachments: [], label: null };
  assert.ok(mailMessageMetaSchema.safeParse(mail).success);
  assert.ok(!mailMessageMetaSchema.safeParse({ ...mail, subject: 'Q3 salaries' }).success, 'no subject text');
  assert.ok(!mailMessageMetaSchema.safeParse({ ...mail, body: 'hello' }).success, 'no body');
  assert.ok(idpUserSchema.safeParse({ idp_id: 'u', email: 'u@acme.com', display_name: 'U', manager_id: null, groups: [], active: true, account_kind: 'person', risk_level: null, updated_at: 1 }).success);
  assert.ok(identitySignalSchema.safeParse({ signal_id: 's', idp_user_id: 'u', kind: 'impossible_travel', outcome: 'success', risk_level: 'high', ip: null, country: 'IN', app: null, at: 1 }).success);
  assert.ok(mdmDeviceSchema.safeParse({ mdm_id: 'm', serial: null, hostname: 'h', os: 'macos', os_version: '15', owner_email: null, compliant: true, managed: true, last_check_in: null }).success);
});

test('contract 6: the interfaces are implementable (type-level) with the exact vault shape', async () => {
  const leases = new Set<string>();
  const vault = {
    type: 'fake',
    test: async () => ({ ok: true, detail: 'ok', wider_than_needed: false }),
    read: async (_path: string): Promise<SecretValue> => ({ value: Buffer.from('s3cret'), lease_id: null, ttl_s: null, revocable: false }),
    mintDynamic: async (_role: string, ttlS: number): Promise<SecretValue> => { leases.add('l1'); return { value: Buffer.from('dyn'), lease_id: 'l1', ttl_s: ttlS, revocable: true }; },
    revoke: async (leaseId: string) => { leases.delete(leaseId); },
  } satisfies VaultConnector;
  const s = await vault.mintDynamic('db', 900);
  assert.equal(s.revocable, true);
  s.value.fill(0);
  assert.equal(s.value.toString('hex'), '000000', 'callers can zero the buffer');
  await vault.revoke(s.lease_id!);
  assert.equal(leases.size, 0);
  const chat: InteractiveChannel = { type: 'slack', test: vault.test, deliver: async () => ({ external_ref: 'm1' }), sendApproval: async () => ({ external_ref: 'm2' }), verifyCallback: async () => null };
  assert.equal(await chat.verifyCallback({ headers: {}, rawBody: Buffer.alloc(0), receivedAt: 0 }), null, 'unverified callbacks resolve to null');
  const mailc: MailConnector = { type: 'm365', test: vault.test, listMessages: async () => ({ items: [], next_cursor: null }), scan: async (_id, fn) => fn(Buffer.from('body'), []) };
  assert.equal(await mailc.scan('x', async (b) => b.length), 4);
});
