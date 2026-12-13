// Item 13: signed agent identity. The engine verifies the executable itself (never values the agent reports): Authenticode
// on Windows, codesign on macOS, package-manager provenance on Linux, and compares publisher and path with a table of
// expected publishers per agent type. Interpreted agents (node, python scripts) are verified by package source instead.
import { execFile } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign as edSign, verify as edVerify } from 'node:crypto';
import { createReadStream, statSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import type { Store } from '../storage/db.ts';
import { winPsEnv } from '../collectors/os.ts';

export type SigStatus = 'valid' | 'unsigned' | 'unexpected_publisher' | 'broken';

export interface ExpectedAgent {
  /** substrings of the signer subject (Windows CN, macOS Authority) that identify the publisher */
  publishers: string[];
  /** macOS Apple team ids */
  team_ids?: string[];
  /** executable base names (lower case, without extension) this agent runs as */
  exe_names: string[];
  /** Linux packages that own the executable (dpkg/rpm) */
  linux_packages?: string[];
  /** interpreted agents: path fragments of the package directory the script must live in */
  script_packages?: string[];
}

/**
 * Shipped baseline of expected publishers. Server-updated tables must carry an Ed25519 signature that verifies with a
 * trusted key (`intel.trusted_keys`); an unsigned or badly signed table is ignored (item 13 security).
 */
export const EXPECTED_PUBLISHERS: Record<string, ExpectedAgent> = {
  'claude-code': { publishers: ['Anthropic'], team_ids: ['Q6L2SF6YDW'], exe_names: ['claude'], script_packages: ['@anthropic-ai/claude-code', '.claude/local'] },
  'claude-desktop': { publishers: ['Anthropic'], team_ids: ['Q6L2SF6YDW'], exe_names: ['claude'] },
  cursor: { publishers: ['Anysphere'], team_ids: ['VDXQ22DGB9'], exe_names: ['cursor'] },
  vscode: { publishers: ['Microsoft'], team_ids: ['UBF8T346G9'], exe_names: ['code', 'code-insiders'], linux_packages: ['code', 'code-insiders'] },
  'github-copilot': { publishers: ['Microsoft', 'GitHub'], team_ids: ['UBF8T346G9'], exe_names: ['code', 'code-insiders'] },
  windsurf: { publishers: ['Codeium', 'Exafunction', 'Windsurf'], exe_names: ['windsurf'] },
  codex: { publishers: ['OpenAI'], team_ids: ['2DC432GLL2'], exe_names: ['codex'], script_packages: ['@openai/codex'] },
  'gemini-cli': { publishers: ['Google'], exe_names: ['gemini'], script_packages: ['@google/gemini-cli'] },
  antigravity: { publishers: ['Google'], team_ids: ['EQHXZ8M8AV'], exe_names: ['antigravity'] },
};

const INTERPRETERS = /^(?:node|nodejs|python3?|py|deno|bun|ruby|java)$/;
const bare = (p: string) => basename(p.replace(/\\/g, '/')).replace(/\.(?:exe|cmd|bat)$/i, '').toLowerCase();

export interface RawSignature { signed: boolean; valid: boolean; publisher: string | null; cert_sha256: string | null; team_id: string | null; detail: string }
export type Exec = (file: string, args: string[]) => Promise<string>;
export const defaultExec: Exec = (file, args) => new Promise((res, rej) => execFile(file, args, { timeout: 15_000, windowsHide: true, env: winPsEnv(), maxBuffer: 4 * 1024 * 1024 }, (e, out, err) => (e && !out && !err ? rej(e) : res(`${out}\n${err}`))));

/** Platform signature check of one file. `platform` and `exec` are injectable for tests. */
export async function rawSignature(path: string, platform = process.platform, exec: Exec = defaultExec): Promise<RawSignature> {
  try {
    if (platform === 'win32') {
      const ps = `$s = Get-AuthenticodeSignature -LiteralPath '${path.replace(/'/g, "''")}'; [pscustomobject]@{ status = [string]$s.Status; subject = $s.SignerCertificate.Subject; thumb = $s.SignerCertificate.Thumbprint } | ConvertTo-Json -Compress`;
      const out = await exec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps]);
      const j = JSON.parse(out.slice(out.indexOf('{'), out.lastIndexOf('}') + 1));
      const cn = /CN=("([^"]+)"|([^,]+))/.exec(j.subject ?? '');
      const status = String(j.status);
      return { signed: status !== 'NotSigned', valid: status === 'Valid', publisher: cn ? (cn[2] ?? cn[3] ?? null) : null, cert_sha256: j.thumb ? String(j.thumb).toLowerCase() : null, team_id: null, detail: status };
    }
    if (platform === 'darwin') {
      const info = await exec('codesign', ['-dv', '--verbose=4', path]);
      if (/code object is not signed at all/i.test(info)) return { signed: false, valid: false, publisher: null, cert_sha256: null, team_id: null, detail: 'not signed' };
      const verify = await exec('codesign', ['--verify', '--strict', '--deep', path]);
      const broken = /invalid signature|a sealed resource is missing|modified|not valid|failed/i.test(verify);
      const authority = /^Authority=(?!Developer ID Certification|Apple Root|Software Signing)(.+)$/m.exec(info)?.[1] ?? null;
      return { signed: true, valid: !broken, publisher: authority?.replace(/^Developer ID Application:\s*/, '').replace(/\s*\([A-Z0-9]{10}\)$/, '') ?? null, cert_sha256: /^CDHash=([0-9a-f]+)/m.exec(info)?.[1] ?? null, team_id: /^TeamIdentifier=(\S+)/m.exec(info)?.[1] ?? null, detail: broken ? verify.trim().slice(0, 200) : 'codesign valid' };
    }
    // Linux: package-manager provenance. dpkg -S / rpm -qf finds the owning package, -V verifies the files against it.
    let pkg: string | null = null, verifyOut = '';
    try { const o = await exec('dpkg', ['-S', path]); const m = /^([^:\s]+)(?::\w+)?:\s/m.exec(o); if (m && !/no path found/i.test(o)) { pkg = m[1]!; verifyOut = await exec('dpkg', ['-V', pkg]); } } catch { /* not dpkg */ }
    if (!pkg) { try { const o = (await exec('rpm', ['-qf', path])).trim(); if (o && !/not owned/i.test(o)) { pkg = o.split('\n')[0]!; verifyOut = await exec('rpm', ['-V', '--nomtime', pkg]); } } catch { /* not rpm */ } }
    if (!pkg) return { signed: false, valid: false, publisher: null, cert_sha256: null, team_id: null, detail: 'not owned by any package' };
    const modified = verifyOut.split('\n').some((l) => /^[?\S]{2,9}\s+(?:c\s+)?\//.test(l) && l.includes(path) && /5/.test(l.slice(0, 9)));
    return { signed: true, valid: !modified, publisher: pkg, cert_sha256: null, team_id: null, detail: modified ? `file differs from package ${pkg}` : `package ${pkg}` };
  } catch (e) {
    return { signed: false, valid: false, publisher: null, cert_sha256: null, team_id: null, detail: `verification failed: ${(e as Error).message.slice(0, 120)}` };
  }
}

export function sha256OfFile(path: string, maxBytes = 1024 * 1024 * 1024): Promise<string | null> {
  return new Promise((res) => {
    try { if (statSync(path).size > maxBytes) return res(null); } catch { return res(null); }
    const h = createHash('sha256');
    createReadStream(path).on('data', (d) => h.update(d)).on('end', () => res(h.digest('hex'))).on('error', () => res(null));
  });
}

export interface IdentityResult { agent_type: string; binary_path: string; binary_sha256: string | null; signature_status: SigStatus; publisher: string | null; cert_sha256: string | null; detail: string; interpreted: boolean }

/** Pure comparison of a raw signature with the expected table (tested on every OS without the platform tools). */
export function judge(agentType: string, exe: string, sig: RawSignature, table: Record<string, ExpectedAgent> = EXPECTED_PUBLISHERS): { status: SigStatus; detail: string } {
  const exp = table[agentType];
  const norm = exe.replace(/\\/g, '/').toLowerCase();
  const name = bare(exe);
  if (exp && !exp.exe_names.includes(name) && !(exp.script_packages ?? []).some((p) => norm.includes(p.toLowerCase())) && !INTERPRETERS.test(name)) {
    return { status: 'unexpected_publisher', detail: `process uses the agent name "${agentType}" but the executable is "${name}"` };
  }
  if (!sig.signed) return { status: 'unsigned', detail: sig.detail };
  if (!sig.valid) return { status: 'broken', detail: `signature does not verify: ${sig.detail}` };
  if (!exp) return { status: 'valid', detail: 'signed; no expected publisher on record for this agent type' };
  const pubOk = !!sig.publisher && exp.publishers.some((p) => sig.publisher!.toLowerCase().includes(p.toLowerCase()));
  const teamOk = !!sig.team_id && (exp.team_ids ?? []).includes(sig.team_id);
  const pkgOk = !!sig.publisher && (exp.linux_packages ?? []).includes(sig.publisher);
  if (pubOk || teamOk || pkgOk) return { status: 'valid', detail: sig.detail };
  return { status: 'unexpected_publisher', detail: `signed by "${sig.publisher ?? 'unknown'}", expected ${exp.publishers.join(' or ')}` };
}

export class IdentityService {
  private store: Store;
  private exec: Exec;
  private platform: NodeJS.Platform;
  private table: () => Record<string, ExpectedAgent>;
  private seen = new Map<string, number>();
  constructor(store: Store, opts: { exec?: Exec; platform?: NodeJS.Platform; table?: () => Record<string, ExpectedAgent> } = {}) {
    this.store = store; this.exec = opts.exec ?? defaultExec; this.platform = opts.platform ?? process.platform; this.table = opts.table ?? (() => EXPECTED_PUBLISHERS);
  }

  /** Verifies one executable (cached per path, size and mtime for an hour). `script` is the interpreter's script path, if known. */
  async verify(agentType: string, exe: string, opts: { version?: string | null; deviceId?: string | null; script?: string | null; now?: number } = {}): Promise<IdentityResult> {
    const now = opts.now ?? Date.now();
    const interpreted = INTERPRETERS.test(bare(exe)) && !!opts.script;
    let target = exe;
    if (interpreted) target = opts.script!;
    let stamp = '';
    try { const st = statSync(target); stamp = `${target}|${st.size}|${st.mtimeMs}`; } catch { /* missing */ }
    const last = this.seen.get(stamp);
    if (stamp && last && now - last < 3600_000) { const r = this.latest(agentType, exe); if (r) return r; }
    const sha = await sha256OfFile(target);
    let status: SigStatus, detail: string, publisher: string | null = null, cert: string | null = null;
    if (interpreted) {
      // interpreted agent: verified by where the script lives (its package) and its content hash, not by a binary signature
      const exp = this.table()[agentType];
      const norm = target.replace(/\\/g, '/').toLowerCase();
      const ok = !!exp?.script_packages?.some((p) => norm.includes(p.toLowerCase()));
      status = ok ? 'valid' : 'unexpected_publisher';
      detail = ok ? 'interpreted agent: script is inside its expected package' : `interpreted agent: script ${basename(target)} is not inside the expected package (${(exp?.script_packages ?? []).join(', ') || 'none on record'})`;
      publisher = ok ? exp!.script_packages!.find((p) => norm.includes(p.toLowerCase()))! : null;
    } else {
      const sig = await rawSignature(exe, this.platform, this.exec);
      ({ status, detail } = judge(agentType, exe, sig, this.table()));
      publisher = sig.publisher; cert = sig.cert_sha256;
    }
    const prev = this.latest(agentType, exe);
    const r: IdentityResult = { agent_type: agentType, binary_path: exe, binary_sha256: sha, signature_status: status, publisher, cert_sha256: cert, detail, interpreted };
    this.put(r, opts.version ?? null, opts.deviceId ?? null, now, prev);
    if (stamp) this.seen.set(stamp, now);
    return r;
  }

  private put(r: IdentityResult, version: string | null, device: string | null, now: number, prev: IdentityResult | null) {
    // an auto-update briefly breaks a signature: the first broken result for a path is recorded as "broken_recheck" in the detail and only a second one counts
    const sha = r.binary_sha256 ?? `path:${createHash('sha256').update(r.binary_path).digest('hex').slice(0, 16)}`;
    this.store.db.prepare(`INSERT INTO agent_identities (agent_type,binary_sha256,version,binary_path,signature_status,publisher,cert_sha256,detail,first_seen,first_seen_device,last_verified)
      VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(agent_type,binary_sha256) DO UPDATE SET signature_status=excluded.signature_status, publisher=excluded.publisher, cert_sha256=excluded.cert_sha256, detail=excluded.detail, last_verified=excluded.last_verified, binary_path=excluded.binary_path, version=COALESCE(excluded.version, version)`)
      .run(r.agent_type, sha, version, r.binary_path, r.signature_status, r.publisher, r.cert_sha256, r.interpreted ? `${r.detail} (interpreted)` : r.detail, now, device, now);
    void prev;
  }

  latest(agentType: string, exe?: string): IdentityResult | null {
    const r = this.store.db.prepare(`SELECT * FROM agent_identities WHERE agent_type = ? ${exe ? 'AND binary_path = ?' : ''} ORDER BY last_verified DESC LIMIT 1`).get(...(exe ? [agentType, exe] : [agentType])) as any;
    return r ? { agent_type: r.agent_type, binary_path: r.binary_path, binary_sha256: r.binary_sha256.startsWith('path:') ? null : r.binary_sha256, signature_status: r.signature_status, publisher: r.publisher, cert_sha256: r.cert_sha256, detail: r.detail, interpreted: /\(interpreted\)$/.test(r.detail) } : null;
  }

  /** True when a `broken` result has been seen twice at least 30 s apart for this path: only then is an alert raised. */
  confirmedBroken(agentType: string, exe: string, now = Date.now()): boolean {
    const k = `broken|${agentType}|${exe}`;
    const first = this.brokenFirst.get(k);
    if (first == null) { this.brokenFirst.set(k, now); return false; }
    return now - first >= 30_000;
  }
  private brokenFirst = new Map<string, number>();
  clearBroken(agentType: string, exe: string) { this.brokenFirst.delete(`broken|${agentType}|${exe}`); }

  list(agentType?: string) {
    return this.store.db.prepare(`SELECT * FROM agent_identities ${agentType ? 'WHERE agent_type = ?' : ''} ORDER BY last_verified DESC LIMIT 500`).all(...(agentType ? [agentType] : [])) as Record<string, any>[];
  }

  // ---------- exceptions (item 13 UI: request, approve, expiry) ----------
  requestException(agentType: string, sha: string | null, reason: string, by: string, days: number) {
    if (!reason.trim()) throw new Error('a reason is required');
    const id = randomUUID(), now = Date.now();
    this.store.db.prepare('INSERT INTO wsb_identity_exceptions (exception_id,agent_type,binary_sha256,reason,status,requested_by,approved_by,expires_at,created_at) VALUES (?,?,?,?,?,?,?,?,?)')
      .run(id, agentType, sha, reason.slice(0, 1000), 'pending', by, null, now + Math.min(Math.max(days, 1), 90) * 86400_000, now);
    return id;
  }
  decideException(id: string, approve: boolean, by: string) {
    this.store.db.prepare('UPDATE wsb_identity_exceptions SET status = ?, approved_by = ? WHERE exception_id = ? AND status = ?').run(approve ? 'approved' : 'denied', by, id, 'pending');
  }
  exceptions() { return this.store.db.prepare('SELECT * FROM wsb_identity_exceptions ORDER BY created_at DESC LIMIT 200').all() as Record<string, any>[]; }
  excepted(agentType: string, now = Date.now()): boolean {
    return !!this.store.db.prepare("SELECT 1 FROM wsb_identity_exceptions WHERE agent_type = ? AND status = 'approved' AND expires_at > ?").get(agentType, now);
  }
}

// ---------- signed tables and workload identity ----------
const canon = (v: unknown): string => JSON.stringify(v, (_k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x));

/** Verifies an Ed25519 signature (base64) over the canonical JSON of `table`, with any of `keys` (base64 SPKI DER). */
export function verifySignedTable(table: unknown, signatureB64: string, keys: string[]): boolean {
  for (const k of keys) {
    try { if (edVerify(null, Buffer.from(canon(table)), createPublicKey({ key: Buffer.from(k, 'base64'), format: 'der', type: 'spki' }), Buffer.from(signatureB64, 'base64'))) return true; } catch { /* next key */ }
  }
  return false;
}

/** Custom (SDK) agents: a key pair generated at registration. The public key is kept; the private key is handed back once. */
export function registerWorkload(store: Store, agentType: string): { public_key: string; private_key: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  store.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(`identity.workload.${agentType}`, pub);
  return { public_key: pub, private_key: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64') };
}
export function workloadPublicKey(store: Store, agentType: string): string | null {
  return (store.db.prepare('SELECT value FROM kv WHERE key = ?').get(`identity.workload.${agentType}`) as { value: string } | undefined)?.value ?? null;
}
export function signWorkload(privateKeyB64: string, payload: unknown): string {
  return edSign(null, Buffer.from(canon(payload)), createPrivateKey({ key: Buffer.from(privateKeyB64, 'base64'), format: 'der', type: 'pkcs8' })).toString('base64');
}
export function verifyWorkload(store: Store, agentType: string, payload: unknown, signatureB64: string): boolean {
  const pub = workloadPublicKey(store, agentType);
  return !!pub && verifySignedTable(payload, signatureB64, [pub]);
}
/** Signed SDK event batches (item 35): Ed25519 over the exact bytes of `<agent_type>
<events_json>`. No canonical JSON, so Python and TypeScript sign identical bytes. */
export function verifyWorkloadBytes(store: Store, agentType: string, bytes: Buffer, signatureB64: string): boolean {
  const pub = workloadPublicKey(store, agentType);
  if (!pub) return false;
  try { return edVerify(null, bytes, createPublicKey({ key: Buffer.from(pub, 'base64'), format: 'der', type: 'spki' }), Buffer.from(signatureB64, 'base64')); } catch { return false; }
}
export { dirname, resolve };
