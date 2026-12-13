// `Cortextrace --enrol --server=URL --token=TOKEN [--ca-sha256=HEX | --ca-file=PATH]`: the command the fleet console shows (item 17).
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import type { EnrolRequest } from '../fleet/link.ts';

/** Null when the command line asks for nothing; throws a readable error when it asks for something incomplete. Electron adds switches of its own, so unknown ones are ignored. */
export function enrolArgs(argv: string[], cwd: string): EnrolRequest | null {
  const { values: v } = parseArgs({ args: argv.slice(1), strict: false, allowPositionals: true, options: { enrol: { type: 'boolean' }, server: { type: 'string' }, token: { type: 'string' }, 'ca-file': { type: 'string' }, 'ca-sha256': { type: 'string' } } });
  if (v.enrol !== true) return null;
  const str = (k: string) => (typeof v[k] === 'string' && v[k] ? (v[k] as string) : undefined);
  const server = str('server'), token = str('token'), file = str('ca-file'), sha = str('ca-sha256');
  if (!server || !URL.canParse(server) || new URL(server).protocol !== 'https:' || !token) throw new Error('Use: --enrol --server=https://your-server --token=TOKEN, as shown in the fleet console.');
  return { server_url: server, token, ...(file ? { ca_pem: readFileSync(resolve(cwd, file), 'utf8') } : {}), ...(sha ? { ca_sha256: sha } : {}) };
}
