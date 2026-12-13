// The vault connectors against real services (CI job `broker-live`); tests/broker.test.ts covers the same code with fakes.
//   CORTEXTRACE_TEST_VAULT        http://localhost:8200 of a `vault server -dev` with root token `root`
//   CORTEXTRACE_TEST_AWS_ENDPOINT http://localhost:4566 of LocalStack with secretsmanager and sts
//   CORTEXTRACE_TEST_VAULT_PG     optional postgres:// URL as Vault sees it, for the database engine
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createConnector } from '../src/broker/connectors/factory.ts';
import { sign } from '../src/broker/sigv4.ts';

const VAULT = process.env.CORTEXTRACE_TEST_VAULT, AWS = process.env.CORTEXTRACE_TEST_AWS_ENDPOINT, PG = process.env.CORTEXTRACE_TEST_VAULT_PG;
const run = Date.now().toString(36);

const root = async (method: string, path: string, body?: unknown) => {
  const r = await fetch(`${VAULT}/v1/${path}`, { method, headers: { 'x-vault-token': 'root', 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path}: ${r.status}`);
  return r.status === 204 ? null : ((await r.json()) as any);
};
const vault = (o: Record<string, unknown>, credential: () => Promise<string>) =>
  createConnector({ type: 'hashicorp_vault', display_name: 'live', address: VAULT!, namespace: null, auth_method: 'token', mount: 'secret', engine: 'kv2', credential_ref: 'env:X', ...o } as never, { home: '.', credential });

test('HashiCorp Vault: token and AppRole read KV v2, and an expired login is renewed', { skip: !VAULT && 'set CORTEXTRACE_TEST_VAULT' }, async () => {
  await root('POST', `secret/data/app-${run}`, { data: { password: 'made-up-value', port: 5432 } });
  const byToken = vault({}, async () => 'root');
  assert.equal((await byToken.test()).wider_than_needed, true, 'a root token is reported as too wide');
  assert.equal((await byToken.read(`app-${run}#password`)).value.toString(), 'made-up-value');
  assert.ok((await byToken.list!('')).includes(`app-${run}`));
  await assert.rejects(byToken.read('nope'), /not found/);

  // a policy that reads one path, and a login that lives two seconds
  await root('PUT', `sys/policies/acl/ct-${run}`, { policy: `path "secret/data/app-${run}" { capabilities = ["read"] }` });
  if (!(await root('GET', 'sys/auth')).data['approle/']) await root('POST', 'sys/auth/approle', { type: 'approle' });
  await root('POST', `auth/approle/role/ct-${run}`, { token_policies: [`ct-${run}`], token_ttl: '2s', token_max_ttl: '2s' });
  const role_id = (await root('GET', `auth/approle/role/ct-${run}/role-id`)).data.role_id;
  const secret_id = (await root('POST', `auth/approle/role/ct-${run}/secret-id`, {})).data.secret_id;
  const byRole = vault({ auth_method: 'approle' }, async () => JSON.stringify({ role_id, secret_id }));
  assert.equal((await byRole.test()).wider_than_needed, false);
  assert.equal((await byRole.read(`app-${run}#password`)).value.toString(), 'made-up-value');
  await assert.rejects(byRole.read('other'), /permission denied/, 'the policy still applies');
  await new Promise((r) => setTimeout(r, 3000));
  assert.equal((await byRole.read(`app-${run}#password`)).value.toString(), 'made-up-value', 'the login expired in between');
});

test('HashiCorp Vault: database credentials are issued and revoked', { skip: !(VAULT && PG) && 'set CORTEXTRACE_TEST_VAULT and CORTEXTRACE_TEST_VAULT_PG' }, async () => {
  const mount = `db-${run}`;
  await root('POST', `sys/mounts/${mount}`, { type: 'database' });
  await root('POST', `${mount}/config/pg`, { plugin_name: 'postgresql-database-plugin', allowed_roles: ['ro'], connection_url: PG });
  await root('POST', `${mount}/roles/ro`, { db_name: 'pg', creation_statements: [`CREATE ROLE "{{name}}" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'`], default_ttl: '1h', max_ttl: '2h' });
  const c = vault({ engine: 'database', mount }, async () => 'root');
  const s = await c.mintDynamic!('ro', 300);
  const v = JSON.parse(s.value.toString());
  assert.ok(v.username && v.password && s.lease_id);
  assert.equal(s.ttl_s, 300);
  await c.revoke(s.lease_id!);
  const gone = await fetch(`${VAULT}/v1/sys/leases/lookup`, { method: 'PUT', headers: { 'x-vault-token': 'root' }, body: JSON.stringify({ lease_id: s.lease_id }) });
  assert.equal(gone.status, 400, 'the lease no longer exists');
  await root('DELETE', `sys/mounts/${mount}`);
});

test('AWS: Secrets Manager values and STS roles', { skip: !AWS && 'set CORTEXTRACE_TEST_AWS_ENDPOINT' }, async () => {
  const keys = { accessKeyId: 'test', secretAccessKey: 'test' };
  const body = JSON.stringify({ Name: `ci/${run}`, SecretString: JSON.stringify({ token: 'made-up-value' }), ClientRequestToken: crypto.randomUUID() });
  const made = await fetch(`${AWS}/`, { method: 'POST', body, headers: sign({ method: 'POST', url: `${AWS}/`, region: 'ap-south-1', service: 'secretsmanager', body, credentials: keys, headers: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': 'secretsmanager.CreateSecret' } }) });
  assert.equal(made.status, 200);
  const deps = { home: '.', credential: async () => '', env: { AWS_ACCESS_KEY_ID: 'test', AWS_SECRET_ACCESS_KEY: 'test' }, endpoints: { secretsmanager: `${AWS}/`, sts: AWS } };
  const role = 'arn:aws:iam::000000000000:role/agent';
  // the secret is read after assuming a role, as docs/BROKER.md recommends
  const sm = createConnector({ type: 'aws_secrets_manager', display_name: 'live', region: 'ap-south-1', auth_method: 'iam_role', role_arn: role, profile: null } as never, deps);
  assert.equal((await sm.test()).ok, true);
  assert.equal((await sm.read(`ci/${run}#token`)).value.toString(), 'made-up-value');
  await assert.rejects(sm.read('ci/none'), /HTTP 400/);
  const sts = createConnector({ type: 'aws_sts', display_name: 'live', region: 'ap-south-1', auth_method: 'iam_role', role_arn: role, profile: null } as never, deps);
  const s = await sts.mintDynamic!('', 900);
  const v = JSON.parse(s.value.toString());
  assert.ok(v.AWS_ACCESS_KEY_ID && v.AWS_SECRET_ACCESS_KEY && v.AWS_SESSION_TOKEN);
});
