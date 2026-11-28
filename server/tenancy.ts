// Tenants, per-tenant data keys and signing keys (items 18, 20).
// KEK (server-wide, from env/KMS) seals each tenant's data key (DEK); the DEK seals that tenant's Ed25519 signing key
// and any other sensitive column. Deleting the tenant_keys row crypto-shreds everything sealed with it.
import { generateKeyPairSync, createPrivateKey, randomBytes, type KeyObject } from 'node:crypto';
import { ed25519Raw } from '../src/fleet/envelope.ts';
import { SIGNED_PAYLOAD_TYPES } from '../src/contracts/policy.ts';
import { seal, unseal, randomId } from './crypto.ts';
import type { Db, Q } from './db.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';
import { ApiError } from './app.ts';

/** Managed-device defaults that differ from personal mode (spec item 1 config, M2-D7). */
export const MANAGED_DEFAULTS = { gate: { mode: 'ask_on_risky' }, approvals: { self_approval: 'low_only' }, policy: { require_signature: true } } as const;

export interface SigningKey { key_id: string; private: KeyObject; public_b64: string }

export class Tenancy {
  private kek: Buffer;
  private cache = new Map<string, { dek: Buffer; key: SigningKey }>();
  constructor(kek: Buffer) {
    if (kek.length !== 32) throw new Error('the key-encryption key must be 32 bytes');
    this.kek = kek;
  }

  async create(db: Db, t: { name: string; region: string; parent_tenant_id: string | null; quotas: Record<string, number> }, by: string, tenantId = randomId('t_')) {
    const now = Date.now();
    await db.tx('', (q) => q('SELECT ct_create_tenant($1, $2, $3, $4, $5, $6)', [tenantId, t.name, t.region, t.parent_tenant_id, t.quotas, now]));
    await db.tx(tenantId, async (q) => {
      const dek = randomBytes(32);
      await q('INSERT INTO tenant_keys (dek_sealed, created_at) VALUES ($1, $2)', [seal(this.kek, dek, `dek:${tenantId}`), now]);
      await this.rotateSigningKey(q, tenantId, dek);
      const store = pgConfigStore(q, tenantId);
      await store.updateSettings(MANAGED_DEFAULTS, { actor: { type: 'system', id: 'fleet', role: null, via: 'tenant.create' } });
      await store.appendAudit({ actor: { type: 'user', id: by, role: 'owner', via: 'fleet' }, action: 'tenant.created', category: 'identity', target: tenantId, subject: tenantId, after: { name: t.name, region: t.region, parent: t.parent_tenant_id }, tenant_id: tenantId });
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
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const keyId = `${tenantId}-${Date.now().toString(36)}`;
    await q('INSERT INTO signing_keys (key_id, public_key, private_sealed, purposes, created_at) VALUES ($1,$2,$3,$4,$5)',
      [keyId, ed25519Raw(publicKey), seal(d, privateKey.export({ format: 'pem', type: 'pkcs8' }) as string, `sign:${tenantId}:${keyId}`), [...SIGNED_PAYLOAD_TYPES], Date.now()]);
    this.cache.delete(tenantId);
    return keyId;
  }

  /** Current signing key. ponytail: software Ed25519 sealed in Postgres; a KMS/HSM signer replaces it where available (manual check). */
  async signingKey(q: Q, tenantId: string): Promise<SigningKey> {
    const c = this.cache.get(tenantId);
    if (c) return c.key;
    const dek = await this.dek(q, tenantId);
    const r = (await q('SELECT key_id, public_key, private_sealed FROM signing_keys WHERE not_after IS NULL ORDER BY created_at DESC LIMIT 1'))[0];
    if (!r) throw new ApiError(500, 'internal', 'tenant has no signing key');
    const key = { key_id: r.key_id, private: createPrivateKey(unseal(dek, r.private_sealed, `sign:${tenantId}:${r.key_id}`).toString()), public_b64: r.public_key };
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
