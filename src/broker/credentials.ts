import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Sealer } from '../egress/ca.ts';

/**
 * Connector credentials (C-20: "the crown jewels"). Configs name them with a `credential_ref`:
 *  - `keychain:<name>`: kept here, sealed with Electron safeStorage on desktop; headless (or Linux `basic_text`) in an
 *    ACL'd 0600 file (owner rule, same as the CA key).
 *  - `env:<NAME>`: read from the engine's environment (CI, containers).
 *  - `kms:<id>`: envelope-encrypted server store; only the fleet server relay resolves these.
 * Values never reach logs, events, the database or error messages.
 */
export class CredentialStore {
  private file: string;
  private sealer: Sealer | null;
  private writeSecret: (file: string, content: string) => void;

  constructor(dataDir: string, sealer: Sealer | null, writeSecret: (file: string, content: string) => void) {
    this.file = join(dataDir, 'broker', 'credentials.json');
    this.sealer = sealer;
    this.writeSecret = writeSecret;
  }

  private read(): Record<string, { sealed: boolean; v: string }> {
    if (!existsSync(this.file)) return {};
    try { return JSON.parse(readFileSync(this.file, 'utf8')); } catch { return {}; }
  }

  names() { return Object.keys(this.read()).sort(); }
  get storage() { return this.sealer ? 'safe_storage' as const : 'file' as const; }

  set(name: string, value: Buffer) {
    if (!/^[A-Za-z0-9._/-]{1,190}$/.test(name)) throw new Error('credential name must be letters, digits, . _ / -');
    const all = this.read();
    all[name] = this.sealer ? { sealed: true, v: this.sealer.seal(value).toString('base64') } : { sealed: false, v: value.toString('base64') };
    mkdirSync(join(this.file, '..'), { recursive: true });
    this.writeSecret(this.file, JSON.stringify(all));
  }

  remove(name: string) {
    const all = this.read();
    if (!(name in all)) return;
    delete all[name];
    this.writeSecret(this.file, JSON.stringify(all));
  }

  /** Resolves a credential_ref to its value. Throws a message that names the ref, never the value. */
  async resolve(ref: string, env: NodeJS.ProcessEnv = process.env): Promise<string> {
    const [kind, ...rest] = ref.split(':');
    const name = rest.join(':');
    if (kind === 'env') {
      const v = env[name];
      if (!v) throw new Error(`credential ${ref} is not set in the engine environment`);
      return v;
    }
    if (kind === 'keychain') {
      const e = this.read()[name];
      if (!e) throw new Error(`credential ${ref} is not stored on this device; add it in Secrets > Vaults`);
      if (e.sealed && !this.sealer) throw new Error(`credential ${ref} was sealed by the desktop app and cannot be read by this engine`);
      const b = Buffer.from(e.v, 'base64');
      const out = e.sealed ? this.sealer!.unseal(b) : b;
      const s = out.toString('utf8');
      out.fill(0);
      return s;
    }
    if (kind === 'kms') throw new Error(`credential ${ref} lives in the fleet server's envelope-encrypted store; use the server relay`);
    throw new Error(`unsupported credential_ref ${ref}`);
  }
}
