import { createSign } from 'node:crypto';
import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { winPsEnv } from '../../collectors/os.ts';
import { sign as sigv4, type Credentials as AwsCreds } from '../sigv4.ts';

import type { SecretValue, TestResult, VaultConnector } from '../../contracts/connectors.ts';

/**
 * Vault connectors (item 6): the frozen `VaultConnector` / `SecretValue` contract (C-21), thin fetch-based clients, no
 * vendor SDKs in the bundle. Values are returned as Buffers so the broker can zero them after delivery; nothing here
 * logs or persists a value, and errors never echo response bodies. Built from a `VaultConfig` in ./factory.ts.
 */
export type { SecretValue, TestResult, VaultConnector };

type Fetch = typeof fetch;
const buf = (v: unknown) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v), 'utf8');
async function ok(res: Response, what: string) {
  if (res.ok) return res;
  // Never echo bodies: they may contain secret material.
  const hint = res.status === 403 ? ' (permission denied: check the connector policy)' : res.status === 404 ? ' (not found: check the mount and path)' : res.status === 401 ? ' (token expired or invalid)' : '';
  throw new Error(`${what} failed: HTTP ${res.status}${hint}`);
}

// ---------- HashiCorp Vault: token / AppRole / Kubernetes auth; KV v2, database and AWS engines ----------
export type VaultAuth = { method: 'token'; token: string } | { method: 'approle'; role_id: string; secret_id: string } | { method: 'kubernetes'; role: string; jwt: string };
/** `auth` as a function is asked again at every login: a mounted Kubernetes token is replaced every hour. */
export interface HashiCorpConfig { address: string; namespace?: string | null; auth: VaultAuth | (() => Promise<VaultAuth>); kv_mount?: string; dynamic_mount?: string }
export class HashiCorpVault implements VaultConnector {
  readonly type = 'hashicorp_vault';
  private token: string | null = null;
  private c: HashiCorpConfig;
  private f: Fetch;
  constructor(c: HashiCorpConfig, f: Fetch = fetch) { this.c = c; this.f = f; }
  private async auth(): Promise<string> {
    if (this.token) return this.token;
    const a = typeof this.c.auth === 'function' ? await this.c.auth() : this.c.auth;
    if (a.method === 'token') return (this.token = a.token);
    const path = a.method === 'approle' ? 'auth/approle/login' : 'auth/kubernetes/login';
    const body = a.method === 'approle' ? { role_id: a.role_id, secret_id: a.secret_id } : { role: a.role, jwt: a.jwt };
    const r = await ok(await this.f(`${this.c.address}/v1/${path}`, { method: 'POST', headers: this.headers(null), body: JSON.stringify(body) }), 'vault login');
    return (this.token = ((await r.json()) as any).auth.client_token);
  }
  private headers(token: string | null): Record<string, string> {
    return { 'content-type': 'application/json', ...(token ? { 'x-vault-token': token } : {}), ...(this.c.namespace ? { 'x-vault-namespace': this.c.namespace } : {}) };
  }
  private async call(method: string, path: string, body?: unknown) {
    const send = async () => this.f(`${this.c.address}/v1/${path}`, { method, headers: this.headers(await this.auth()), body: body === undefined ? undefined : JSON.stringify(body) });
    const cached = this.token !== null;
    let r = await send();
    // Vault answers 403 both for "not allowed" and for an expired login: log in again once before believing the first
    if (r.status === 403 && cached) { this.token = null; r = await send(); }
    return ok(r, `vault ${method} ${path.split('/')[0]}`);
  }
  async test(): Promise<TestResult> {
    const r = (await (await this.call('GET', 'auth/token/lookup-self')).json()) as any;
    const policies: string[] = r.data?.policies ?? [];
    return { ok: true, detail: `token policies: ${policies.join(', ') || 'none'}`, wider_than_needed: policies.includes('root') || policies.includes('admin') };
  }
  async read(path: string): Promise<SecretValue> {
    // "kv/data/app#password" -> field; KV v2 nests data under data.data
    const [p, field] = path.split('#');
    const mount = this.c.kv_mount ?? 'secret';
    const full = p!.startsWith(`${mount}/`) ? p! : `${mount}/data/${p}`;
    const d = ((await (await this.call('GET', full)).json()) as any).data?.data ?? {};
    return { value: buf(field ? d[field] : d), lease_id: null, ttl_s: null, revocable: false };
  }
  async mintDynamic(role: string, ttlS: number): Promise<SecretValue> {
    // "database/creds/readonly" or "aws/creds/deploy"; a bare role name uses the configured engine mount
    const path = role.includes('/') ? role : `${this.c.dynamic_mount ?? 'database'}/creds/${role}`;
    const r = (await (await this.call('GET', path)).json()) as any;
    return { value: buf(r.data), lease_id: r.lease_id ?? null, ttl_s: Math.min(r.lease_duration ?? ttlS, ttlS), revocable: !!r.lease_id };
  }
  async revoke(leaseId: string) { await this.call('PUT', 'sys/leases/revoke', { lease_id: leaseId }); }
  async list(prefix: string) { return (((await (await this.call('LIST', `${this.c.kv_mount ?? 'secret'}/metadata/${prefix}`)).json()) as any).data?.keys ?? []) as string[]; }
}

// ---------- AWS Secrets Manager + STS (SigV4) ----------
export interface AwsConfig { region: string; credentials: AwsCreds | (() => Promise<AwsCreds>); endpoint?: string; sts_endpoint?: string }
export class AwsSecrets implements VaultConnector {
  type: string = 'aws_secrets_manager';
  private c: AwsConfig;
  private f: Fetch;
  constructor(c: AwsConfig, f: Fetch = fetch) { this.c = c; this.f = f; }
  private creds() { return typeof this.c.credentials === 'function' ? this.c.credentials() : Promise.resolve(this.c.credentials); }
  private async sm(target: string, body: unknown) {
    const url = this.c.endpoint ?? `https://secretsmanager.${this.c.region}.amazonaws.com/`;
    const text = JSON.stringify(body);
    const headers = sigv4({ method: 'POST', url, region: this.c.region, service: 'secretsmanager', body: text, credentials: await this.creds(), headers: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': `secretsmanager.${target}` } });
    return (await (await ok(await this.f(url, { method: 'POST', headers, body: text }), `secretsmanager ${target}`)).json()) as any;
  }
  async test() {
    const r = await this.sm('ListSecrets', { MaxResults: 1 });
    return { ok: true, detail: `listed ${r.SecretList?.length ?? 0} secret(s)`, wider_than_needed: undefined };
  }
  async read(path: string): Promise<SecretValue> {
    const [id, field] = path.split('#');
    const r = await this.sm('GetSecretValue', { SecretId: id });
    const raw = r.SecretString ?? Buffer.from(r.SecretBinary ?? '', 'base64').toString('utf8');
    return { value: buf(field ? JSON.parse(raw)[field] : raw), lease_id: null, ttl_s: null, revocable: false };
  }
  /** STS AssumeRole: temporary credentials that expire on their own (revocation = expiry; the broker stops delivery). */
  async mintDynamic(roleArn: string, ttlS: number): Promise<SecretValue> {
    const url = `${this.c.sts_endpoint ?? `https://sts.${this.c.region}.amazonaws.com`}/?Action=AssumeRole&Version=2011-06-15&RoleArn=${encodeURIComponent(roleArn)}&RoleSessionName=cortextrace-broker&DurationSeconds=${Math.max(900, ttlS)}`;
    const headers = sigv4({ method: 'GET', url, region: this.c.region, service: 'sts', credentials: await this.creds() });
    const xml = await (await ok(await this.f(url, { headers }), 'sts AssumeRole')).text();
    const tag = (n: string) => new RegExp(`<${n}>([^<]+)</${n}>`).exec(xml)?.[1] ?? '';
    return { value: buf({ AWS_ACCESS_KEY_ID: tag('AccessKeyId'), AWS_SECRET_ACCESS_KEY: tag('SecretAccessKey'), AWS_SESSION_TOKEN: tag('SessionToken') }), lease_id: null, ttl_s: Math.max(900, ttlS), revocable: false };
  }
  async revoke() { /* STS credentials expire; Secrets Manager values are static (lease only) */ }
}

// ---------- Azure Key Vault (client credentials or managed identity) ----------
export interface AzureConfig { vault_url: string; auth: { method: 'client_credentials'; tenant_id: string; client_id: string; client_secret: string } | { method: 'managed_identity'; client_id?: string }; login_endpoint?: string; imds_endpoint?: string }
export class AzureKeyVault implements VaultConnector {
  readonly type = 'azure_key_vault';
  private token: { v: string; exp: number } | null = null;
  private c: AzureConfig;
  private f: Fetch;
  constructor(c: AzureConfig, f: Fetch = fetch) { this.c = c; this.f = f; }
  private async bearer() {
    if (this.token && this.token.exp > Date.now() + 60_000) return this.token.v;
    const a = this.c.auth;
    let r: any;
    if (a.method === 'client_credentials') {
      const body = new URLSearchParams({ grant_type: 'client_credentials', client_id: a.client_id, client_secret: a.client_secret, scope: 'https://vault.azure.net/.default' });
      r = await (await ok(await this.f(`${this.c.login_endpoint ?? 'https://login.microsoftonline.com'}/${a.tenant_id}/oauth2/v2.0/token`, { method: 'POST', body }), 'azure login')).json();
    } else {
      const q = new URLSearchParams({ 'api-version': '2018-02-01', resource: 'https://vault.azure.net', ...(a.client_id ? { client_id: a.client_id } : {}) });
      r = await (await ok(await this.f(`${this.c.imds_endpoint ?? 'http://169.254.169.254'}/metadata/identity/oauth2/token?${q}`, { headers: { Metadata: 'true' } }), 'azure managed identity')).json();
    }
    this.token = { v: r.access_token, exp: Date.now() + Number(r.expires_in ?? 3000) * 1000 };
    return this.token.v;
  }
  async test() {
    await ok(await this.f(`${this.c.vault_url}/secrets?api-version=7.4&maxresults=1`, { headers: { authorization: `Bearer ${await this.bearer()}` } }), 'azure list');
    return { ok: true, detail: 'listed secrets' };
  }
  async read(name: string): Promise<SecretValue> {
    const r = (await (await ok(await this.f(`${this.c.vault_url}/secrets/${encodeURIComponent(name)}?api-version=7.4`, { headers: { authorization: `Bearer ${await this.bearer()}` } }), 'azure get secret')).json()) as any;
    return { value: buf(r.value), lease_id: null, ttl_s: null, revocable: false };
  }
  async revoke() { /* static secrets: lease only */ }
}

// ---------- Google Secret Manager (service-account JWT or metadata server) ----------
export interface GcpConfig { project: string; auth: { method: 'service_account'; client_email: string; private_key: string; token_uri?: string } | { method: 'metadata' }; endpoint?: string; metadata_endpoint?: string }
export class GoogleSecretManager implements VaultConnector {
  readonly type = 'gcp_secret_manager';
  private token: { v: string; exp: number } | null = null;
  private c: GcpConfig;
  private f: Fetch;
  constructor(c: GcpConfig, f: Fetch = fetch) { this.c = c; this.f = f; }
  private async bearer() {
    if (this.token && this.token.exp > Date.now() + 60_000) return this.token.v;
    let r: any;
    if (this.c.auth.method === 'service_account') {
      const a = this.c.auth;
      const now = Math.floor(Date.now() / 1000);
      const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
      const unsigned = `${b64({ alg: 'RS256', typ: 'JWT' })}.${b64({ iss: a.client_email, scope: 'https://www.googleapis.com/auth/cloud-platform', aud: a.token_uri ?? 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 })}`;
      const jwt = `${unsigned}.${createSign('RSA-SHA256').update(unsigned).sign(a.private_key).toString('base64url')}`;
      const body = new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt });
      r = await (await ok(await this.f(a.token_uri ?? 'https://oauth2.googleapis.com/token', { method: 'POST', body }), 'google token')).json();
    } else {
      r = await (await ok(await this.f(`${this.c.metadata_endpoint ?? 'http://metadata.google.internal'}/computeMetadata/v1/instance/service-accounts/default/token`, { headers: { 'Metadata-Flavor': 'Google' } }), 'google metadata token')).json();
    }
    this.token = { v: r.access_token, exp: Date.now() + Number(r.expires_in ?? 3000) * 1000 };
    return this.token.v;
  }
  private base() { return this.c.endpoint ?? 'https://secretmanager.googleapis.com/v1'; }
  async test() {
    await ok(await this.f(`${this.base()}/projects/${this.c.project}/secrets?pageSize=1`, { headers: { authorization: `Bearer ${await this.bearer()}` } }), 'google list');
    return { ok: true, detail: 'listed secrets' };
  }
  async read(name: string): Promise<SecretValue> {
    const [secret, version = 'latest'] = name.split('@');
    const r = (await (await ok(await this.f(`${this.base()}/projects/${this.c.project}/secrets/${encodeURIComponent(secret!)}/versions/${version}:access`, { headers: { authorization: `Bearer ${await this.bearer()}` } }), 'google access secret')).json()) as any;
    return { value: Buffer.from(r.payload?.data ?? '', 'base64'), lease_id: null, ttl_s: null, revocable: false };
  }
  async revoke() { /* static secrets: lease only */ }
}

// ---------- 1Password Connect ----------
export interface OnePasswordConfig { connect_url: string; token: string }
export class OnePasswordConnect implements VaultConnector {
  readonly type = 'onepassword';
  private c: OnePasswordConfig;
  private f: Fetch;
  constructor(c: OnePasswordConfig, f: Fetch = fetch) { this.c = c; this.f = f; }
  private get(path: string, what: string) { return this.f(`${this.c.connect_url}/v1/${path}`, { headers: { authorization: `Bearer ${this.c.token}` } }).then((r) => ok(r, what)); }
  async test() {
    const vaults = (await (await this.get('vaults', '1password list vaults')).json()) as any[];
    return { ok: true, detail: `${vaults.length} vault(s) visible`, wider_than_needed: vaults.length > 3 };
  }
  async read(path: string): Promise<SecretValue> {
    // "<vault id>/<item id>#<field label>"
    const [ids, field = 'password'] = path.split('#');
    const [vault, item] = ids!.split('/');
    const r = (await (await this.get(`vaults/${encodeURIComponent(vault!)}/items/${encodeURIComponent(item!)}`, '1password get item')).json()) as any;
    const f = (r.fields ?? []).find((x: any) => x.label === field || x.id === field);
    if (!f) throw new Error(`1password: field "${field}" not found`);
    return { value: buf(f.value), lease_id: null, ttl_s: null, revocable: false };
  }
  async revoke() { /* static secrets: lease only */ }
}

// ---------- OS keychain (personal mode) ----------
type Run = (file: string, args: string[], env?: Record<string, string>) => Promise<string>;
const run: Run = (file, args, env) => new Promise((resolve, reject) =>
  execFile(file, args, { windowsHide: true, timeout: 10_000, env: winPsEnv(env), maxBuffer: 1024 * 1024 }, (e, out) => (e ? reject(new Error(`${file.split(/[\\/]/).pop()} failed`)) : resolve(out))));
const PS = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
/** service/account -> macOS `security`, Windows PasswordVault (WinRT, via PowerShell), Linux `secret-tool` (libsecret). */
export class OsKeychain implements VaultConnector {
  readonly type = 'os_keychain';
  private platform: string;
  private exec: Run;
  constructor(platform: string = process.platform, exec: Run = run) { this.platform = platform; this.exec = exec; }
  async test() { return { ok: true, detail: `keychain on ${this.platform}` }; }
  async read(path: string): Promise<SecretValue> {
    const [service, account = ''] = path.split('/');
    let out: string;
    if (this.platform === 'darwin') out = await this.exec('/usr/bin/security', ['find-generic-password', '-s', service!, ...(account ? ['-a', account] : []), '-w']);
    else if (this.platform === 'win32') {
      // Arguments passed through the environment, never interpolated into the script.
      const script = '[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $c = $v.Retrieve($env:CT_SERVICE, $env:CT_ACCOUNT); $c.RetrievePassword(); [Console]::Out.Write($c.Password)';
      out = await this.exec(PS, ['-NoProfile', '-NonInteractive', '-Command', script], { CT_SERVICE: service!, CT_ACCOUNT: account });
    } else out = await this.exec('secret-tool', ['lookup', 'service', service!, ...(account ? ['account', account] : [])]);
    return { value: Buffer.from(out.replace(/\r?\n$/, ''), 'utf8'), lease_id: null, ttl_s: null, revocable: false };
  }
  async revoke() { /* static secrets: lease only */ }
}
