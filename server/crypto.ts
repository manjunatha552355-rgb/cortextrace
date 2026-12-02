// Secrets at rest on the fleet server: envelope encryption (item 20: per-tenant keys, crypto-shredding) and hashed
// credentials (enrolment tokens and session tokens: SHA-256 of 256-bit random values; API keys: argon2id, C-13).
import { argon2, createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const argon2Async = promisify(argon2);
export const sha256 = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');
export const randomToken = (prefix: string, bytes = 32) => `${prefix}${randomBytes(bytes).toString('base64url')}`;
export const randomId = (prefix: string) => `${prefix}${randomBytes(12).toString('hex')}`;

/** AES-256-GCM: `v1.<iv>.<tag>.<ciphertext>` (base64url). `aad` binds the value to its row (tenant, purpose). */
export function seal(key: Buffer, plain: Buffer | string, aad: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return ['v1', iv, c.getAuthTag(), ct].map((x) => (typeof x === 'string' ? x : x.toString('base64url'))).join('.');
}

export function unseal(key: Buffer, sealed: string, aad: string): Buffer {
  const [v, iv, tag, ct] = sealed.split('.');
  if (v !== 'v1' || !iv || !tag || ct === undefined) throw new Error('sealed value has an unknown format');
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([d.update(Buffer.from(ct, 'base64url')), d.final()]);
}

// argon2id, OWASP 2024 minimum profile (19 MiB, t=2, p=1)
const A2 = { memory: 19_456, passes: 2, parallelism: 1, tagLength: 32 };
export async function argon2idHash(secret: string): Promise<string> {
  const nonce = randomBytes(16);
  const tag = await argon2Async('argon2id', { message: secret, nonce, ...A2 });
  return `$argon2id$v=19$m=${A2.memory},t=${A2.passes},p=${A2.parallelism}$${nonce.toString('base64url')}$${tag.toString('base64url')}`;
}

export async function argon2idVerify(secret: string, encoded: string): Promise<boolean> {
  const m = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([\w-]+)\$([\w-]+)$/.exec(encoded);
  if (!m) return false;
  const want = Buffer.from(m[5]!, 'base64url');
  const tag = await argon2Async('argon2id', { message: secret, nonce: Buffer.from(m[4]!, 'base64url'), memory: Number(m[1]), passes: Number(m[2]), parallelism: Number(m[3]), tagLength: want.length });
  return tag.length === want.length && timingSafeEqual(tag, want);
}
