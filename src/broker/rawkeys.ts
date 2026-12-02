import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { SECRET_PATTERNS } from '../core/redact.ts';

export interface RawKey { location: string; name: string; key_type: string; fingerprint: string }

/** Config files of the agents we know; relative to the home directory (item 5, raw-key discovery). */
const FILES = ['.claude/settings.json', '.claude.json', '.cursor/mcp.json', '.codex/config.toml', '.gemini/settings.json', '.windsurf/mcp.json', '.cline/mcp.json', '.mcp.json'];
/** Only formats that are certainly a credential: generic "assigned_secret" and JWT/bearer matches are too noisy here. */
const TYPES = new Set(['private_key', 'aws_access_key', 'github_token', 'anthropic_key', 'openai_key', 'google_api_key', 'slack_token', 'stripe_key']);

const fp = (v: string) => createHash('sha256').update(v).digest('hex').slice(0, 8);

/**
 * Finds long-lived keys in agent config files and the environment. Reports names, types and an 8-hex hash prefix only:
 * the value is hashed in place and never stored, logged or returned.
 */
export function scanRawKeys(home: string, env: NodeJS.ProcessEnv = process.env, extraFiles: string[] = []): RawKey[] {
  const out: RawKey[] = [];
  const seen = new Set<string>();
  const add = (k: RawKey) => { const id = `${k.location}|${k.name}|${k.fingerprint}`; if (!seen.has(id)) { seen.add(id); out.push(k); } };
  for (const [name, value] of Object.entries(env)) {
    if (!value || value.length > 8192) continue;
    for (const p of SECRET_PATTERNS) {
      if (!TYPES.has(p.label)) continue;
      p.re.lastIndex = 0;
      const m = p.re.exec(value);
      if (m) { add({ location: 'environment', name, key_type: p.label, fingerprint: fp(m[0]) }); break; }
    }
  }
  const files = [...FILES.map((f) => join(home, f)), ...(env.APPDATA ? [join(env.APPDATA, 'Claude', 'claude_desktop_config.json')] : []), ...extraFiles];
  for (const f of files) {
    let text: string;
    try { if (!existsSync(f) || statSync(f).size > 1024 * 1024) continue; text = readFileSync(f, 'utf8'); } catch { continue; }
    for (const p of SECRET_PATTERNS) {
      if (!TYPES.has(p.label)) continue;
      p.re.lastIndex = 0;
      for (const m of text.matchAll(p.re)) {
        const lineStart = text.lastIndexOf('\n', m.index!) + 1;
        const key = /["']?([A-Za-z0-9_.-]{1,64})["']?\s*[:=]\s*["']?$/.exec(text.slice(lineStart, m.index!))?.[1] ?? p.label;
        add({ location: f, name: key, key_type: p.label, fingerprint: fp(m[0]) });
      }
    }
  }
  return out;
}
