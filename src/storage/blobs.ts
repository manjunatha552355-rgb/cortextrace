import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { BLOB_KEY, MAX_PAGE, type BlobMeta, type BlobStore, type BlobPutOptions } from '../contracts/storage.ts';

/**
 * Local BlobStore: one file per key under `root` plus a `<key>.meta` sidecar. Files are user-only (0600, dirs 0700).
 * No WORM: a user-level process cannot stop the same user deleting files, so `worm` is false and callers that need
 * object lock (audit anchors, evidence) ship to the server or the remote anchor receiver instead.
 */
export class FileBlobStore implements BlobStore {
  readonly worm = false;
  readonly root: string;

  constructor(root: string) {
    this.root = root;
    mkdirSync(root, { recursive: true, mode: 0o700 });
  }

  private path(key: string) {
    if (!BLOB_KEY.test(key)) throw new Error(`invalid blob key: ${key.slice(0, 80)}`);
    return join(this.root, ...key.split('/'));
  }

  put(key: string, data: Uint8Array, opts: BlobPutOptions = {}): BlobMeta {
    const p = this.path(key);
    const meta: BlobMeta = {
      key, size: data.byteLength, sha256: createHash('sha256').update(data).digest('hex'), content_type: opts.content_type ?? 'application/octet-stream',
      created_at: Date.now(), expires_at: opts.expires_at ?? null, retain_until: opts.retain_until ?? null,
    };
    mkdirSync(dirname(p), { recursive: true, mode: 0o700 });
    for (const [file, body] of [[p, data], [`${p}.meta`, JSON.stringify(meta)]] as const) {
      writeFileSync(`${file}.tmp`, body, { mode: 0o600 });
      renameSync(`${file}.tmp`, file);
      try { chmodSync(file, 0o600); } catch { /* not supported on every filesystem */ }
    }
    return meta;
  }

  head(key: string): BlobMeta | null {
    const p = this.path(key);
    return existsSync(`${p}.meta`) ? JSON.parse(readFileSync(`${p}.meta`, 'utf8')) as BlobMeta : null;
  }

  get(key: string) {
    const meta = this.head(key);
    return meta ? { data: readFileSync(this.path(key)), meta } : null;
  }

  delete(key: string): boolean {
    const meta = this.head(key);
    if (!meta) return false;
    if (meta.retain_until && meta.retain_until > Date.now()) throw new Error(`blob ${key} is retained until ${new Date(meta.retain_until).toISOString()}`);
    const p = this.path(key);
    rmSync(p, { force: true });
    rmSync(`${p}.meta`, { force: true });
    return true;
  }

  list(prefix: string, cursor: string | null = null, limit = 100) {
    const keys: string[] = [];
    const walk = (dir: string) => {
      if (!existsSync(dir)) return;
      for (const d of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, d.name);
        if (d.isDirectory()) walk(full);
        else if (d.name.endsWith('.meta')) keys.push(relative(this.root, full).split(sep).join('/').slice(0, -'.meta'.length));
      }
    };
    walk(this.root);
    // ponytail: full directory walk per call; fine for local evidence and snapshot counts, an index if that grows large
    const all = keys.filter((k) => k.startsWith(prefix) && (!cursor || k > cursor)).sort();
    const n = Math.min(Math.max(limit, 1), MAX_PAGE);
    const items = all.slice(0, n).map((k) => this.head(k)!);
    return { items, next_cursor: all.length > n ? items.at(-1)!.key : null };
  }
}
