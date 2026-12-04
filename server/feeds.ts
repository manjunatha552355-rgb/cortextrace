// Daily sync of the CISA Known Exploited Vulnerabilities catalogue (item 72). Off by default: an air-gapped install imports
// advisories and the KEV list as an offline bundle (POST /v2/vulnerabilities/advisories) instead. The fetch is injected so a
// test (and an install behind a proxy) controls the network; only the catalogue's CVE ids are read from the response.
import type { Q } from './db.ts';
import { rescanDevice, recomputeHealth } from './routes/sensor.ts';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const DAY = 86_400_000;

/** Marks the advisories whose CVE is in the catalogue as exploited and matches every device again. Returns the number marked, or null when it is not yet due. */
export async function syncKev(q: Q, o: { fetch: typeof fetch; url: string; now: number; force?: boolean }): Promise<number | null> {
  const last = Number((await q<{ value: string }>(`SELECT value FROM kv WHERE key = 'feeds.kev_last'`))[0]?.value ?? 0);
  if (!o.force && o.now - last < DAY) return null;
  const res = await o.fetch(o.url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(`KEV feed answered ${res.status}`);
  const body = (await res.json()) as { vulnerabilities?: { cveID?: unknown }[] };
  const ids = (body.vulnerabilities ?? []).map((v) => v.cveID).filter((x): x is string => typeof x === 'string' && /^[A-Za-z0-9-]{3,40}$/.test(x));
  if (!ids.length) throw new Error('the KEV feed held no CVE ids');
  const marked = (await q(`UPDATE sensor_advisories SET data = jsonb_set(data, '{kev}', 'true') WHERE cve_id = ANY($1) AND (data->>'kev')::boolean IS NOT TRUE RETURNING 1`, [ids])).length;
  if (marked) for (const d of await q<{ device_id: string }>('SELECT device_id FROM sensor_state WHERE inventory IS NOT NULL')) { await rescanDevice(q, d.device_id, o.now); await recomputeHealth(q, d.device_id); }
  await q(`INSERT INTO kv (key, value) VALUES ('feeds.kev_last', $1) ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value`, [String(o.now)]);
  return marked;
}
