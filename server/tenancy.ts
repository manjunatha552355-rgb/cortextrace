// Tenants, per-tenant data keys and signing keys (items 18, 20).
// KEK (server-wide, from env/KMS) seals each tenant's data key (DEK); the DEK seals that tenant's Ed25519 signing key
// and any other sensitive column. Deleting the tenant_keys row crypto-shreds everything sealed with it.
import { generateKeyPairSync, createPrivateKey, randomBytes } from 'node:crypto';
import { ed25519Raw } from '../src/fleet/envelope.ts';
import { SIGNED_PAYLOAD_TYPES } from '../src/contracts/policy.ts';
import { seal, unseal, randomId } from './crypto.ts';
import type { Db, Q } from './db.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';
import { ApiError } from './app.ts';
import { awsCredentialsFromEnv, awsKmsSigner, commandSigner, localSigner, type Signer } from './signer.ts';
import type { ServerConfig } from './config.ts';

/** Managed-device defaults that differ from personal mode (spec item 1 config, M2-D7). */
export const MANAGED_DEFAULTS = { gate: { mode: 'ask_on_risky' }, approvals: { self_approval: 'low_only' }, policy: { require_signature: true } } as const;

/** The tenant's current signing key; `sign` is the only way to use it (the private key may not be in this process at all). */
export interface SigningKey { key_id: string; public_b64: string; sign(message: Buffer): Promise<Buffer> }

export class Tenancy {
  private kek: Buffer;
  private cache = new Map<string, { dek: Buffer; key: SigningKey }>();
  private signing: ServerConfig['signing'];
  private fetchImpl: typeof fetch | undefined;
  private nowFn: (() => number) | undefined;
  constructor(kek: Buffer, o: { signing?: ServerConfig['signing']; fetch?: typeof fetch; now?: () => number } = {}) {
    if (kek.length !== 32) throw new Error('the key-encryption key must be 32 bytes');
    this.kek = kek;
    this.signing = o.signing ?? { provider: 'local', command: null, aws_kms: null };
    this.fetchImpl = o.fetch;
    this.nowFn = o.now;
  }

  /** A signer for a key held outside the server, per the config; `ref` is the stored key reference (null: derive from the config). */
  private async external(provider: 'command' | 'aws_kms', tenantId: string, ref: string | null): Promise<Signer> {
    const s = this.signing;
    if (provider === 'command') {
      if (!s.command) throw new ApiError(500, 'internal', 'a tenant signing key needs the command signer, but signing.command is not configured');
      return commandSigner(s.command, tenantId);
    }
    if (!s.aws_kms) throw new ApiError(500, 'internal', 'a tenant signing key needs AWS KMS, but signing.aws_kms is not configured');
    const k = s.aws_kms;
    return awsKmsSigner({ region: k.region, keyId: ref ?? k.key_id.replaceAll('{tenant_id}', tenantId), endpoint: k.endpoint, fetch: this.fetchImpl, now: this.nowFn,
      credentials: awsCredentialsFromEnv(k.access_key_id_env, k.secret_access_key_env, k.session_token_env) });
  }

  async create(db: Db, t: { name: string; region: string; parent_tenant_id: string | null; quotas: Record<string, number> }, by: string, tenantId = randomId('t_')) {
    const now = Date.now();
    // one transaction: a tenant without its keys could never be used or created again
    await db.tx('', async (sys) => {
      await sys('SELECT ct_create_tenant($1, $2, $3, $4, $5, $6)', [tenantId, t.name, t.region, t.parent_tenant_id, t.quotas, now]);
      await db.tx(tenantId, async (q) => {
        const dek = randomBytes(32);
        await q('INSERT INTO tenant_keys (dek_sealed, created_at) VALUES ($1, $2)', [seal(this.kek, dek, `dek:${tenantId}`), now]);
        await this.rotateSigningKey(q, tenantId, dek);
        const store = pgConfigStore(q, tenantId);
        await store.updateSettings(MANAGED_DEFAULTS, { actor: { type: 'system', id: 'fleet', role: null, via: 'tenant.create' } });
        await store.appendAudit({ actor: { type: 'user', id: by, role: 'owner', via: 'fleet' }, action: 'tenant.created', category: 'identity', target: tenantId, subject: tenantId, after: { name: t.name, region: t.region, parent: t.parent_tenant_id }, tenant_id: tenantId });
      });
    });
    return tenantId;
  }

  private async dek(q: Q, tenantId: string): Promise<Buffer> {
    const r = (await q<{ dek_sealed: string }>('SELECT dek_sealed FROM tenant_keys'))[0];
    if (!r) throw new ApiError(410, 'not_found', 'tenant keys destroyed');
    return unseal(this.kek, r.dek_sealed, `dek:${tenantId}`);
  }

  /** Seals bytes with the tenant data key (archives, evidence): destroying the key (shred) makes them unreadable. */
  async sealBytes(q: Q, tenantId: string, plain: Buffer, purpose: string): Promise<string> { return seal(await this.dek(q, tenantId), plain, `blob:${tenantId}:${purpose}`); }
  async openBytes(q: Q, tenantId: string, sealed: string, purpose: string): Promise<Buffer> { return unseal(await this.dek(q, tenantId), sealed, `blob:${tenantId}:${purpose}`); }

  async rotateSigningKey(q: Q, tenantId: string, dek?: Buffer) {
    const d = dek ?? await this.dek(q, tenantId);
    const keyId = `${tenantId}-${Date.now().toString(36)}`;
    const provider = this.signing.provider;
    if (provider !== 'local') {
      // the private key never exists here: register the public half the external signer reports
      const s = await this.external(provider, tenantId, null);
      await q('INSERT INTO signing_keys (key_id, public_key, private_sealed, purposes, created_at, provider, key_ref) VALUES ($1,$2,NULL,$3,$4,$5,$6)', [keyId, s.public_b64, [...SIGNED_PAYLOAD_TYPES], Date.now(), provider, s.key_ref]);
    } else {
      const { privateKey, publicKey } = generateKeyPairSync('ed25519');
      await q('INSERT INTO signing_keys (key_id, public_key, private_sealed, purposes, created_at) VALUES ($1,$2,$3,$4,$5)',
        [keyId, ed25519Raw(publicKey), seal(d, privateKey.export({ format: 'pem', type: 'pkcs8' }) as string, `sign:${tenantId}:${keyId}`), [...SIGNED_PAYLOAD_TYPES], Date.now()]);
    }
    this.cache.delete(tenantId);
    return keyId;
  }

  /** Current signing key, wherever it lives (sealed software key, KMS, HSM command): see server/signer.ts and decision WSC-22. */
  async signingKey(q: Q, tenantId: string): Promise<SigningKey> {
    const c = this.cache.get(tenantId);
    if (c) return c.key;
    const dek = await this.dek(q, tenantId); // a shredded tenant cannot sign, whatever the provider
    const r = (await q('SELECT key_id, public_key, private_sealed, provider, key_ref FROM signing_keys WHERE not_after IS NULL ORDER BY created_at DESC LIMIT 1'))[0];
    if (!r) throw new ApiError(500, 'internal', 'tenant has no signing key');
    let signer: Signer;
    if (r.provider === 'local') signer = localSigner(createPrivateKey(unseal(dek, r.private_sealed, `sign:${tenantId}:${r.key_id}`).toString()));
    else {
      signer = await this.external(r.provider, tenantId, r.key_ref);
      // the key behind the alias or command must still be the one published to endpoints
      if (signer.public_b64 !== r.public_key) throw new ApiError(500, 'internal', `the ${r.provider} key no longer matches the public key published for ${r.key_id}; rotate the signing key`);
    }
    const key: SigningKey = { key_id: r.key_id, public_b64: r.public_key, sign: (m) => signer.sign(m) };
    this.cache.set(tenantId, { dek, key });
    return key;
  }

  async publicKeys(q: Q) {
    return (await q('SELECT key_id, public_key, purposes, not_after FROM signing_keys ORDER BY created_at')).map((r) => ({
      key_id: r.key_id as string, alg: 'Ed25519' as const, public_key: r.public_key as string, purposes: r.purposes, not_after: r.not_after == null ? null : Number(r.not_after),
    }));
  }

  /** Item 20 edge case: soft delete, then destroy the data key; anything sealed with it is unreadable from here on. */
  async shred(db: Db, tenantId: string) {
    await db.tx(tenantId, async (q) => {
      await q('DELETE FROM tenant_keys');
      await q('UPDATE tenants SET deleted_at = $1 WHERE deleted_at IS NULL', [Date.now()]);
    });
    this.cache.delete(tenantId);
  }
}
