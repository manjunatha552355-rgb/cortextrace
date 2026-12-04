import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import type { SecretValue, TestResult, VaultConfig, VaultConnector } from '../../contracts/connectors.ts';
import type { Credentials as AwsCreds } from '../sigv4.ts';
import { HashiCorpVault, AwsSecrets, AzureKeyVault, GoogleSecretManager, OnePasswordConnect, OsKeychain } from './index.ts';

export interface FactoryDeps {
  /** resolves a credential_ref (CredentialStore.resolve) */
  credential: (ref: string) => Promise<string>;
  fetch?: typeof fetch;
  env?: NodeJS.ProcessEnv;
  home: string;
  /** endpoint overrides, tests and private endpoints only */
  endpoints?: Partial<Record<'sts' | 'secretsmanager' | 'sso' | 'login' | 'imds' | 'gcp' | 'gcp_metadata', string>>;
  exec?: (file: string, args: string[], env?: Record<string, string>) => Promise<string>;
}

const K8S_TOKEN = '/var/run/secrets/kubernetes.io/serviceaccount/token';

/** Parses an INI file (~/.aws/credentials, ~/.aws/config). */
export function parseIni(text: string): Record<string, Record<string, string>> {
  const out: Record<string, Record<string, string>> = {};
  let sec = '';
  for (const raw of text.split(/\r?\n/)) {
    const l = raw.trim();
    if (!l || l.startsWith('#') || l.startsWith(';')) continue;
    const m = /^\[(.+)\]$/.exec(l);
    if (m) { sec = m[1]!.trim(); out[sec] ??= {}; continue; }
    const i = l.indexOf('=');
    if (i > 0 && sec) out[sec]![l.slice(0, i).trim()] = l.slice(i + 1).trim();
  }
  return out;
}

/**
 * AWS base credentials: the engine environment, or a named profile (static keys in ~/.aws/credentials, or an IAM
 * Identity Center / SSO profile using the token cached by `aws sso login`). With `role_arn` the connector assumes that
 * role first (least privilege) and caches the temporary credentials until shortly before they expire.
 */
function awsCredentials(c: Extract<VaultConfig, { type: 'aws_secrets_manager' | 'aws_sts' }>, d: FactoryDeps): () => Promise<AwsCreds> {
  const env = d.env ?? process.env;
  const f = d.fetch ?? fetch;
  let cached: { c: AwsCreds; exp: number } | null = null;
  const base = async (): Promise<AwsCreds> => {
    if (!c.profile) {
      if (!env.AWS_ACCESS_KEY_ID || !env.AWS_SECRET_ACCESS_KEY) throw new Error('no AWS credentials in the engine environment; set a profile');
      return { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY, sessionToken: env.AWS_SESSION_TOKEN };
    }
    const dir = join(d.home, '.aws');
    const creds = existsSync(join(dir, 'credentials')) ? parseIni(readFileSync(join(dir, 'credentials'), 'utf8'))[c.profile] : undefined;
    if (creds?.aws_access_key_id && creds.aws_secret_access_key) return { accessKeyId: creds.aws_access_key_id, secretAccessKey: creds.aws_secret_access_key, sessionToken: creds.aws_session_token };
    const cfgIni = existsSync(join(dir, 'config')) ? parseIni(readFileSync(join(dir, 'config'), 'utf8')) : {};
    const p = cfgIni[`profile ${c.profile}`] ?? cfgIni[c.profile];
    if (!p?.sso_account_id || !p.sso_role_name) throw new Error(`AWS profile ${c.profile} has neither static keys nor an SSO role`);
    const session = p.sso_session ? cfgIni[`sso-session ${p.sso_session}`] : p;
    const region = session?.sso_region ?? p.sso_region ?? c.region;
    const startUrl = session?.sso_start_url ?? p.sso_start_url;
    const cacheDir = join(dir, 'sso', 'cache');
    const tokens = existsSync(cacheDir) ? readdirSync(cacheDir).map((n) => { try { return JSON.parse(readFileSync(join(cacheDir, n), 'utf8')); } catch { return null; } }) : [];
    const tok = tokens.find((t) => t?.accessToken && (t.startUrl === startUrl || (p.sso_session && t.sessionName === p.sso_session)) && Date.parse(t.expiresAt) > Date.now());
    if (!tok) throw new Error(`AWS SSO session for profile ${c.profile} expired: run "aws sso login --profile ${c.profile}"`);
    const url = `${d.endpoints?.sso ?? `https://portal.sso.${region}.amazonaws.com`}/federation/credentials?role_name=${encodeURIComponent(p.sso_role_name)}&account_id=${encodeURIComponent(p.sso_account_id)}`;
    const r = await f(url, { headers: { 'x-amz-sso_bearer_token': tok.accessToken } });
    if (!r.ok) throw new Error(`AWS SSO GetRoleCredentials failed: HTTP ${r.status}`);
    const rc = ((await r.json()) as any).roleCredentials;
    return { accessKeyId: rc.accessKeyId, secretAccessKey: rc.secretAccessKey, sessionToken: rc.sessionToken };
  };
  return async () => {
    if (cached && cached.exp > Date.now() + 120_000) return cached.c;
    const b = await base();
    if (!c.role_arn || c.type === 'aws_sts') { cached = { c: b, exp: Date.now() + 600_000 }; return b; }
    const sts = new AwsSecrets({ region: c.region, credentials: b, sts_endpoint: d.endpoints?.sts }, f);
    const minted = await sts.mintDynamic(c.role_arn, 900);
    const j = JSON.parse(minted.value.toString('utf8'));
    minted.value.fill(0);
    cached = { c: { accessKeyId: j.AWS_ACCESS_KEY_ID, secretAccessKey: j.AWS_SECRET_ACCESS_KEY, sessionToken: j.AWS_SESSION_TOKEN }, exp: Date.now() + 840_000 };
    return cached.c;
  };
}

/** 1Password service accounts: the `op` CLI with OP_SERVICE_ACCOUNT_TOKEN in its environment only. */
class OnePasswordServiceAccount implements VaultConnector {
  readonly type = 'onepassword';
  private token: () => Promise<string>;
  private exec: NonNullable<FactoryDeps['exec']>;
  constructor(token: () => Promise<string>, exec: NonNullable<FactoryDeps['exec']>) { this.token = token; this.exec = exec; }
  async test(): Promise<TestResult> {
    const out = await this.exec('op', ['vault', 'list', '--format', 'json'], { OP_SERVICE_ACCOUNT_TOKEN: await this.token() });
    const n = (JSON.parse(out) as unknown[]).length;
    return { ok: true, detail: `${n} vault(s) visible`, wider_than_needed: n > 3 };
  }
  async read(path: string): Promise<SecretValue> {
    // "<vault>/<item>#<field>" -> op://vault/item/field
    const [ids, field = 'password'] = path.split('#');
    if (!/^[^/\s]+\/[^/\s]+$/.test(ids ?? '') || !/^[\w .-]+$/.test(field)) throw new Error('1password path must be <vault>/<item>#<field>');
    const out = await this.exec('op', ['read', '--no-newline', `op://${ids}/${field}`], { OP_SERVICE_ACCOUNT_TOKEN: await this.token() });
    return { value: Buffer.from(out, 'utf8'), lease_id: null, ttl_s: null, revocable: false };
  }
  async revoke() { /* static secrets: lease only */ }
}

const run = (file: string, args: string[], env?: Record<string, string>) => new Promise<string>((resolve, reject) =>
  execFile(file, args, { windowsHide: true, timeout: 15_000, env: { ...process.env, ...env }, maxBuffer: 1024 * 1024 }, (e, out) => (e ? reject(new Error(`${file} failed`)) : resolve(out))));

/** Builds the connector for a stored vault config. Credentials are resolved lazily, at first use, never kept in config. */
export function createConnector(c: VaultConfig, d: FactoryDeps): VaultConnector {
  const f = d.fetch ?? fetch;
  const cred = (ref: string | null) => async () => { if (!ref) throw new Error('this auth method needs a credential_ref'); return d.credential(ref); };
  switch (c.type) {
    case 'hashicorp_vault': {
      // Auth credentials are resolved on first use by a lazily built client.
      let inner: HashiCorpVault | null = null;
      const get = async () => {
        if (inner) return inner;
        const secret = await d.credential(c.credential_ref);
        const auth = c.auth_method === 'token' ? { method: 'token' as const, token: secret }
          : c.auth_method === 'approle' ? { method: 'approle' as const, ...(JSON.parse(secret) as { role_id: string; secret_id: string }) }
            : { method: 'kubernetes' as const, role: c.role ?? '', jwt: secret || (existsSync(K8S_TOKEN) ? readFileSync(K8S_TOKEN, 'utf8').trim() : '') };
        inner = new HashiCorpVault({ address: c.address, namespace: c.namespace, auth, kv_mount: c.engine === 'kv2' ? c.mount : 'secret', dynamic_mount: c.mount }, f);
        return inner;
      };
      return {
        type: c.type,
        test: async () => (await get()).test(),
        read: async (p) => { if (c.engine !== 'kv2') throw new Error(`the ${c.engine} engine issues dynamic credentials; use a dynamic reference`); return (await get()).read(p); },
        mintDynamic: async (role, ttl) => { if (c.engine === 'kv2') throw new Error('KV v2 holds static secrets; use a static reference'); return (await get()).mintDynamic(role, ttl); },
        revoke: async (id) => (await get()).revoke(id),
        list: async (prefix) => (await get()).list(prefix),
      };
    }
    case 'aws_secrets_manager': {
      const a = new AwsSecrets({ region: c.region, credentials: awsCredentials(c, d), endpoint: d.endpoints?.secretsmanager, sts_endpoint: d.endpoints?.sts }, f);
      return { type: c.type, test: () => a.test(), read: (p) => a.read(p), revoke: () => a.revoke() };
    }
    case 'aws_sts': {
      const a = new AwsSecrets({ region: c.region, credentials: awsCredentials(c, d), sts_endpoint: d.endpoints?.sts }, f);
      a.type = 'aws_sts';
      return {
        type: c.type,
        test: async () => { const r = await a.mintDynamic(c.role_arn, 900); r.value.fill(0); return { ok: true, detail: `assumed ${c.role_arn}` }; },
        read: async () => { throw new Error('AWS STS issues dynamic credentials only; use a dynamic reference'); },
        mintDynamic: (role, ttl) => a.mintDynamic(role || c.role_arn, ttl),
        revoke: () => a.revoke(),
      };
    }
    case 'azure_key_vault': {
      let inner: AzureKeyVault | null = null;
      const get = async () => inner ??= new AzureKeyVault({
        vault_url: c.vault_url, login_endpoint: d.endpoints?.login, imds_endpoint: d.endpoints?.imds,
        auth: c.auth_method === 'service_principal'
          ? { method: 'client_credentials', tenant_id: c.tenant_id ?? '', client_id: c.client_id ?? '', client_secret: await cred(c.credential_ref)() }
          : { method: 'managed_identity', client_id: c.client_id ?? undefined },
      }, f);
      return { type: c.type, test: async () => (await get()).test(), read: async (p) => (await get()).read(p), revoke: async () => {} };
    }
    case 'gcp_secret_manager': {
      let inner: GoogleSecretManager | null = null;
      const get = async () => {
        if (inner) return inner;
        if (c.auth_method === 'service_account') {
          const k = JSON.parse(await cred(c.credential_ref)()) as { client_email: string; private_key: string; token_uri?: string };
          return (inner = new GoogleSecretManager({ project: c.project_id, endpoint: d.endpoints?.gcp, auth: { method: 'service_account', client_email: k.client_email, private_key: k.private_key, token_uri: k.token_uri } }, f));
        }
        return (inner = new GoogleSecretManager({ project: c.project_id, endpoint: d.endpoints?.gcp, metadata_endpoint: d.endpoints?.gcp_metadata, auth: { method: 'metadata' } }, f));
      };
      return { type: c.type, test: async () => (await get()).test(), read: async (p) => (await get()).read(p), revoke: async () => {} };
    }
    case 'onepassword': {
      if (c.mode === 'service_account') return new OnePasswordServiceAccount(cred(c.credential_ref), d.exec ?? run);
      let inner: OnePasswordConnect | null = null;
      const get = async () => inner ??= new OnePasswordConnect({ connect_url: c.connect_url ?? '', token: await cred(c.credential_ref)() }, f);
      return { type: c.type, test: async () => (await get()).test(), read: async (p) => (await get()).read(p), revoke: async () => {} };
    }
    case 'os_keychain': {
      const k = new OsKeychain(process.platform, d.exec);
      return { type: c.type, test: () => k.test(), read: (p) => k.read(`${c.service_prefix}${p}`), revoke: async () => {} };
    }
  }
}

const RETRYABLE = /HTTP (429|5\d\d)|ECONNRESET|ETIMEDOUT|fetch failed/;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms).unref?.());

/**
 * Backoff and request coalescing (item 6 edge case: vault rate limits). Identical concurrent reads share one request;
 * 429/5xx and network errors are retried with exponential backoff (3 attempts); every call is capped by `timeoutMs`.
 * A failing connector only ever fails its own secret request (it never blocks gate decisions).
 */
export function resilient(c: VaultConnector, opts: { timeoutMs?: number; baseDelayMs?: number } = {}): VaultConnector {
  const timeout = opts.timeoutMs ?? 15_000;
  const base = opts.baseDelayMs ?? 250;
  const inflight = new Map<string, Promise<SecretValue>>();
  const attempt = async <T>(fn: () => Promise<T>): Promise<T> => {
    for (let i = 0; ; i++) {
      try {
        let t: NodeJS.Timeout | undefined;
        const capped = Promise.race([fn(), new Promise<never>((_, rej) => { t = setTimeout(() => rej(new Error(`vault did not answer within ${timeout / 1000} s`)), timeout); })]);
        return await capped.finally(() => clearTimeout(t));
      } catch (e) {
        if (i >= 2 || !RETRYABLE.test((e as Error).message)) throw e;
        await wait(base * 2 ** i + Math.floor(Math.random() * base));
      }
    }
  };
  // Coalesced callers each get their own copy, so one caller zeroing its buffer cannot blank another's.
  // ponytail: the shared original is left to GC rather than zeroed; zero it after the last copy if that matters.
  const share = (key: string, fn: () => Promise<SecretValue>) => {
    let p = inflight.get(key);
    if (!p) { p = attempt(fn).finally(() => inflight.delete(key)); inflight.set(key, p); }
    return p.then((v) => ({ ...v, value: Buffer.from(v.value) }));
  };
  return {
    type: c.type,
    test: () => attempt(() => c.test()),
    read: (path) => share(`read|${path}`, () => c.read(path)),
    ...(c.mintDynamic ? { mintDynamic: (role: string, ttl: number) => attempt(() => c.mintDynamic!(role, ttl)) } : {}),
    revoke: (id) => attempt(() => c.revoke(id)),
    ...(c.list ? { list: (p: string) => attempt(() => c.list!(p)) } : {}),
  };
}
