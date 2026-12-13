// Contract tests for the vault connectors against fake HTTP endpoints with the vendors' request/response shapes.
// Real-service checks (Vault dev server, LocalStack, cloud accounts) are in docs/V2_MANUAL_CHECKS.md.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { HashiCorpVault, AwsSecrets, AzureKeyVault, GoogleSecretManager, OnePasswordConnect, OsKeychain } from '../src/broker/connectors/index.ts';

type Call = { url: string; method: string; headers: Record<string, string>; body: string };
function fake(routes: Record<string, (c: Call) => { status?: number; json?: unknown; text?: string }>) {
  const calls: Call[] = [];
  const f = (async (input: any, init: any = {}) => {
    const url = String(input);
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(init.headers ?? {})) headers[k.toLowerCase()] = String(v);
    const c: Call = { url, method: init.method ?? 'GET', headers, body: init.body == null ? '' : String(init.body) };
    calls.push(c);
    const key = Object.keys(routes).find((k) => url.includes(k));
    if (!key) return new Response('{}', { status: 404 });
    const r = routes[key]!(c);
    const status = r.status ?? 200;
    return new Response(status === 204 ? null : r.text ?? JSON.stringify(r.json ?? {}), { status });
  }) as typeof fetch;
  return { f, calls };
}

test('item 6: HashiCorp Vault: AppRole login, KV v2 read with field, dynamic creds and lease revoke', async () => {
  const { f, calls } = fake({
    'auth/approle/login': () => ({ json: { auth: { client_token: 'hvs.TEST' } } }),
    'secret/data/app': () => ({ json: { data: { data: { password: 'p4ss', user: 'u' } } } }),
    'database/creds/ro': () => ({ json: { lease_id: 'database/creds/ro/abc', lease_duration: 3600, data: { username: 'v-ro', password: 'x' } } }),
    'sys/leases/revoke': () => ({ status: 204, text: '' }),
    'auth/token/lookup-self': () => ({ json: { data: { policies: ['default', 'app-read'] } } }),
  });
  const v = new HashiCorpVault({ address: 'https://vault.test', auth: { method: 'approle', role_id: 'r', secret_id: 's' } }, f);
  assert.equal((await v.read('app#password')).value.toString(), 'p4ss');
  assert.equal(calls[1]!.headers['x-vault-token'], 'hvs.TEST');
  const d = await v.mintDynamic!('database/creds/ro', 900);
  assert.equal(d.lease_id, 'database/creds/ro/abc');
  assert.equal(d.ttl_s, 900, 'TTL capped at what the broker asked for');
  assert.equal(d.revocable, true);
  await v.revoke(d.lease_id!);
  assert.equal(JSON.parse(calls.at(-1)!.body).lease_id, 'database/creds/ro/abc');
  assert.equal((await v.test()).wider_than_needed, false);
});

test('item 6: errors never echo response bodies (they may contain secrets) and give a fix hint', async () => {
  const { f } = fake({ 'secret/data/app': () => ({ status: 403, json: { errors: ['permission denied for password=hunter2'] } }) });
  const v = new HashiCorpVault({ address: 'https://vault.test', auth: { method: 'token', token: 't' } }, f);
  await assert.rejects(() => v.read('app'), (e: Error) => /HTTP 403.*permission denied: check the connector policy/.test(e.message) && !e.message.includes('hunter2'));
});

test('item 6: AWS Secrets Manager is SigV4-signed; STS AssumeRole returns temporary credentials', async () => {
  const { f, calls } = fake({
    'secretsmanager.ap-south-1': () => ({ json: { SecretString: '{"token":"t0k"}' } }),
    'sts.ap-south-1': () => ({ text: '<AssumeRoleResponse><Credentials><AccessKeyId>ASIAX</AccessKeyId><SecretAccessKey>sk</SecretAccessKey><SessionToken>st</SessionToken></Credentials></AssumeRoleResponse>' }),
  });
  const a = new AwsSecrets({ region: 'ap-south-1', credentials: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'x' } }, f);
  assert.equal((await a.read('prod/api#token')).value.toString(), 't0k');
  assert.match(calls[0]!.headers.authorization!, /^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/\d{8}\/ap-south-1\/secretsmanager\/aws4_request/);
  assert.equal(calls[0]!.headers['x-amz-target'], 'secretsmanager.GetSecretValue');
  const s = await a.mintDynamic!('arn:aws:iam::1:role/deploy', 600);
  assert.equal(JSON.parse(s.value.toString()).AWS_ACCESS_KEY_ID, 'ASIAX');
  assert.equal(s.ttl_s, 900, 'STS minimum duration');
  assert.match(calls[1]!.url, /DurationSeconds=900/);
});

test('item 6: Azure Key Vault with client credentials; token cached', async () => {
  const { f, calls } = fake({
    'login.test/tenant/oauth2': () => ({ json: { access_token: 'az', expires_in: 3600 } }),
    'kv.test/secrets/db-password': () => ({ json: { value: 'azpw' } }),
  });
  const z = new AzureKeyVault({ vault_url: 'https://kv.test', login_endpoint: 'https://login.test', auth: { method: 'client_credentials', tenant_id: 'tenant', client_id: 'c', client_secret: 's' } }, f);
  assert.equal((await z.read('db-password')).value.toString(), 'azpw');
  await z.read('db-password');
  assert.equal(calls.filter((c) => c.url.includes('oauth2')).length, 1);
  assert.equal(calls[1]!.headers.authorization, 'Bearer az');
});

test('item 6: Google Secret Manager with a service-account JWT', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const { f, calls } = fake({
    'oauth2.test/token': () => ({ json: { access_token: 'g', expires_in: 3600 } }),
    'versions/latest:access': () => ({ json: { payload: { data: Buffer.from('gpw').toString('base64') } } }),
  });
  const g = new GoogleSecretManager({ project: 'p', endpoint: 'https://sm.test/v1', auth: { method: 'service_account', client_email: 'sa@p.iam', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), token_uri: 'https://oauth2.test/token' } }, f);
  assert.equal((await g.read('api-key')).value.toString(), 'gpw');
  const assertion = new URLSearchParams(calls[0]!.body).get('assertion')!;
  assert.equal(assertion.split('.').length, 3, 'signed JWT');
});

test('item 6: 1Password Connect reads a field from an item', async () => {
  const { f } = fake({ 'vaults/v1/items/i1': () => ({ json: { fields: [{ id: 'f1', label: 'password', value: 'oppw' }] } }) });
  const o = new OnePasswordConnect({ connect_url: 'https://op.test', token: 't' }, f);
  assert.equal((await o.read('v1/i1')).value.toString(), 'oppw');
  await assert.rejects(() => o.read('v1/i1#missing'), /field "missing" not found/);
});

test('item 6: OS keychain uses the platform tool and never interpolates names into a script', async () => {
  const seen: { file: string; args: string[]; env?: Record<string, string> }[] = [];
  const exec = async (file: string, args: string[], env?: Record<string, string>) => { seen.push({ file, args, env }); return 'kcpw\n'; };
  assert.equal((await new OsKeychain('darwin', exec).read('svc/acct')).value.toString(), 'kcpw');
  assert.deepEqual(seen[0]!.args, ['find-generic-password', '-s', 'svc', '-a', 'acct', '-w']);
  await new OsKeychain('win32', exec).read("evil'; Remove-Item C:\\ -Recurse; '/acct");
  assert.ok(!seen[1]!.args.join(' ').includes('Remove-Item'), 'service name is passed via the environment, not the script');
  assert.equal(seen[1]!.env!.CT_SERVICE, "evil'; Remove-Item C:\\ -Recurse; '");
  await new OsKeychain('linux', exec).read('svc');
  assert.deepEqual(seen[2]!.args, ['lookup', 'service', 'svc']);
});
