// WSH-29: live NVD, OSV and EPSS pulls against local fake HTTP servers (no real network): CPE mapping from the inventory,
// pagination, rate-limit backoff, a partly failing source, version-range matching end to end, and the status the console shows.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { cpeCandidates, cvss3Score, nvdToAdvisories, osvToAdvisory, syncAdvisoryFeeds, readFeedStatus } from '../server/feeds.ts';
import { fixture } from './wsc-fixture.ts';

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void;
async function fake(h: Handler) {
  const calls: { method: string; url: string; headers: IncomingMessage['headers']; body: string }[] = [];
  const srv = createServer((req, res) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { calls.push({ method: req.method!, url: req.url!, headers: req.headers, body: b }); h(req, b, res); }); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, calls, close: () => new Promise<void>((r) => srv.close(() => r())) };
}
const send = (res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(body)); };

test('cvss3 scores known vectors; other vector versions are not scored', () => {
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.equal(cvss3Score('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'), 5.5);
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'), 0);
  assert.equal(cvss3Score('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);
  assert.equal(cvss3Score('nonsense'), null);
});

test('cpe mapping: vendor and product are normalised; a missing vendor makes the mapping inferred', () => {
  assert.deepEqual(cpeCandidates({ name: 'Google Chrome', vendor: 'Google LLC' }), [{ vendor: 'google', product: 'google_chrome', inferred: false }, { vendor: 'google', product: 'chrome', inferred: false }]);
  assert.deepEqual(cpeCandidates({ name: 'PuTTY' }), [{ vendor: 'putty', product: 'putty', inferred: true }]);
  assert.deepEqual(cpeCandidates({ name: 'Visual Studio Code', vendor: 'Microsoft Corporation' }), [{ vendor: 'microsoft', product: 'visual_studio_code', inferred: false }]);
  assert.deepEqual(cpeCandidates({ name: 'py:langchain' }).map((c) => c.product), ['langchain']);
  assert.deepEqual(cpeCandidates({ name: '   ' }), []);
});

test('nvd and osv records become advisories with the right ranges, scores and exploited flag', () => {
  const c = { vendor: 'acme', product: 'tool', inferred: false };
  const adv = nvdToAdvisories([
    { id: 'CVE-1', cisaExploitAdd: '2024-01-01', metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8 } }] }, configurations: [{ nodes: [{ cpeMatch: [
      { vulnerable: true, criteria: 'cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*', versionStartIncluding: '1.0.0', versionEndExcluding: '1.5.0' },
      { vulnerable: true, criteria: 'cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*', versionEndIncluding: '0.9.0' },
      { vulnerable: false, criteria: 'cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*', versionEndExcluding: '9' },
      { vulnerable: true, criteria: 'cpe:2.3:a:other:tool:*:*:*:*:*:*:*:*', versionEndExcluding: '9' },
      { vulnerable: true, criteria: 'cpe:2.3:a:acme:tool:2.1:*:*:*:*:*:*:*' }] }] }] },
    { id: 'CVE-2', configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:acme:tool:*:*:*:*:*:*:*:*' }] }] }] },
  ], c, 'Acme Tool');
  assert.equal(adv.length, 1);
  assert.deepEqual(adv[0]!.ranges, [{ introduced: '1.0.0', fixed: '1.5.0' }, { introduced: '0', fixed: null, last_affected: '0.9.0' }, { introduced: '2.1', fixed: null, last_affected: '2.1' }]);
  assert.equal(adv[0]!.kev, true);
  assert.equal(adv[0]!.cvss, 9.8);
  assert.equal(adv[0]!.name, 'Acme Tool');
  assert.equal(nvdToAdvisories([{ id: 'CVE-1', configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:tool:tool:*:*:*:*:*:*:*:*', versionEndExcluding: '2' }] }] }] }], { vendor: 'tool', product: 'tool', inferred: true }, 'tool')[0]!.inferred, true);
  const o = osvToAdvisory({ id: 'GHSA-x', aliases: ['CVE-9'], severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }], affected: [
    { package: { name: 'Langchain', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '0.0.325' }, { introduced: '1.0' }, { last_affected: '1.2' }] }, { type: 'GIT', events: [{ introduced: 'abc' }] }], versions: ['5.5'] },
    { package: { name: 'other', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }] }, { name: 'langchain', ecosystem: 'PyPI' }, 'py:langchain')!;
  assert.deepEqual(o.ranges, [{ introduced: '0', fixed: '0.0.325' }, { introduced: '1.0', fixed: null, last_affected: '1.2' }, { introduced: '5.5', fixed: null, last_affected: '5.5' }]);
  assert.equal(o.cve_id, 'CVE-9');
  assert.equal(o.cvss, 9.8);
  assert.equal(osvToAdvisory({ id: 'X', database_specific: { severity: 'HIGH' }, affected: [{ package: { name: 'p', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] }, { name: 'p', ecosystem: 'npm' }, 'npm:p')!.cvss, 8);
  assert.equal(osvToAdvisory({ id: 'X', affected: [] }, { name: 'p', ecosystem: 'npm' }, 'npm:p'), null);
});

const REPORT = (software: unknown[]) => ({ inventory: {
  hardware: { model: null, cpu: null, cpu_cores: null, ram_mb: null, disk_gb: null, serial_sha256: null }, os: { name: 'Windows', version: '11', build: null, last_boot: null },
  users: [], ips: [], macs: [], security_products: [], software } });

test('NVD: paged by startIndex, rate-limit backoff honours Retry-After, requests are spaced, one failing product is recorded while the others land, ranges match versions end to end', async () => {
  const fx = await fixture();
  const nvd = await fake((req, _b, res) => {
    const u = new URL(req.url!, 'http://x');
    const vms = u.searchParams.get('virtualMatchString')!;
    if (vms.endsWith(':broken:broken')) return send(res, 500, { error: 'boom' });
    const start = Number(u.searchParams.get('startIndex'));
    if (vms.endsWith(':acme:oldtool') && start === 0 && nvd.calls.filter((c) => decodeURIComponent(c.url).includes('acme:oldtool')).length === 1) return send(res, 429, {}, { 'retry-after': '2' });
    const cpe = (extra: Record<string, string>) => ({ vulnerable: true, criteria: 'cpe:2.3:a:acme:oldtool:*:*:*:*:*:*:*:*', ...extra });
    const all = [
      { cve: { id: 'CVE-2024-1001', cisaExploitAdd: '2024-02-02', metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.1 } }] }, configurations: [{ nodes: [{ cpeMatch: [cpe({ versionEndExcluding: '1.5.0' })] }] }] } },
      { cve: { id: 'CVE-2024-1002', metrics: { cvssMetricV31: [{ cvssData: { baseScore: 5 } }] }, configurations: [{ nodes: [{ cpeMatch: [cpe({ versionEndIncluding: '1.2.0' })] }] }] } },
      { cve: { id: 'CVE-2024-1003', metrics: {}, configurations: [{ nodes: [{ cpeMatch: [cpe({ versionStartIncluding: '3.0.0', versionEndExcluding: '3.1.0' })] }] }] } },
    ];
    // two results per page, three in all: the second page is the last
    send(res, 200, { totalResults: 3, resultsPerPage: 2, startIndex: start, vulnerabilities: all.slice(start, start + 2) });
  });
  try {
    const admin = await fx.user(fx.tenants.a, ['owner'], 'u_admin');
    const dev = await fx.device(fx.tenants.a);
    const rep = await fx.api('POST', '/v2/devices/self/sensor-state', { device: dev, body: REPORT([{ name: 'oldtool', vendor: 'Acme Inc', version: '1.2.0' }, { name: 'newtool', vendor: 'Acme Inc', version: '1.9.0' }, { name: 'Broken', vendor: 'Broken Ltd', version: '1.0.0' }]) });
    assert.equal(rep.status, 204);
    // newtool has no advisories at all (its CPE query returns an empty page); Broken answers 500 every time
    const sleeps: number[] = [];
    const st = await fx.db.tx(fx.tenants.a, (q) => syncAdvisoryFeeds(q, { fetch, now: fx.clock.now, sleep: async (ms) => { sleeps.push(ms); }, nvd: { url: nvd.url, api_key: null, min_interval_ms: 6500 } }));
    assert.equal(st!.length, 1);
    assert.equal(st![0]!.source, 'nvd');
    assert.equal(st![0]!.advisories, 3);
    assert.equal(st![0]!.errors.length, 1, JSON.stringify(st));
    assert.match(st![0]!.errors[0]!, /broken:broken/);
    // 429 with Retry-After 2 waited two seconds; pages and products were spaced by the NVD interval; the 500 backed off 1, 2 and 4 seconds
    assert.ok(sleeps.includes(2000), String(sleeps));
    assert.ok(sleeps.includes(6500));
    assert.deepEqual(sleeps.filter((s) => [1000, 2000, 4000].includes(s)).length >= 4, true);
    const keyed = nvd.calls.every((c) => c.headers.apiKey === undefined);
    assert.ok(keyed, 'no key configured, none sent');
    // 1.2.0 is inside both the exclusive-end and the inclusive-end ranges; 3.x ranges do not match; the exploited one ranks first
    const v = (await fx.api('GET', '/v2/vulnerabilities', { token: admin.token })).body.items;
    assert.deepEqual(v.map((x: any) => x.cve_id), ['CVE-2024-1001', 'CVE-2024-1002']);
    assert.equal(v[0].kev, true);
    assert.equal(v[0].badges[0], 'Exploited');
    assert.equal(v[0].fixed_version, '1.5.0');
    assert.equal(v[0].confidence, 'confirmed');
    // the status the console shows records the failure
    const feeds = (await fx.api('GET', '/v2/vulnerabilities/feeds', { token: admin.token })).body;
    assert.equal(feeds.advisories_held, 3);
    const n = feeds.sources.find((s: any) => s.source === 'nvd');
    assert.equal(n.enabled, false, 'the server config has NVD off: the status reports the config, not the test call');
    assert.equal(n.errors.length, 1);
    assert.equal(n.advisories, 3);
    // not due again within a day
    assert.equal(await fx.db.tx(fx.tenants.a, (q) => syncAdvisoryFeeds(q, { fetch, now: fx.clock.now + 1000, nvd: { url: nvd.url, api_key: null } })), null);
    // another tenant sees none of it
    const other = await fx.user(fx.tenants.b, ['owner'], 'u_other');
    assert.equal((await fx.api('GET', '/v2/vulnerabilities', { token: other.token })).body.items.length, 0);
    assert.equal((await fx.api('GET', '/v2/vulnerabilities/feeds', { token: other.token })).body.advisories_held, 0);
    assert.equal((await fx.api('GET', '/v2/vulnerabilities/feeds', { token: (await fx.user(fx.tenants.a, ['executive'], 'u_ex')).token })).status, 403);
  } finally { await nvd.close(); await fx.close(); }
});

test('NVD with an API key sends it and spaces requests by the shorter interval', async () => {
  const fx = await fixture();
  const nvd = await fake((_r, _b, res) => send(res, 200, { totalResults: 0, resultsPerPage: 0, startIndex: 0, vulnerabilities: [] }));
  try {
    const dev = await fx.device(fx.tenants.a);
    await fx.api('POST', '/v2/devices/self/sensor-state', { device: dev, body: REPORT([{ name: 'a1', vendor: 'V1', version: '1' }, { name: 'a2', vendor: 'V2', version: '1' }]) });
    const sleeps: number[] = [];
    await fx.db.tx(fx.tenants.a, (q) => syncAdvisoryFeeds(q, { fetch, now: fx.clock.now, sleep: async (ms) => { sleeps.push(ms); }, nvd: { url: nvd.url, api_key: 'secret-key' } }));
    assert.ok(nvd.calls.length >= 2 && nvd.calls.every((c) => c.headers.apikey === 'secret-key'));
    assert.deepEqual(sleeps, [600]);
  } finally { await nvd.close(); await fx.close(); }
});

test('OSV: batch query, page tokens, full records, a missing record is recorded as a failure; EPSS fills the scores; matching is by the reported package name', async () => {
  const fx = await fixture();
  const osv = await fake((req, body, res) => {
    const u = req.url!;
    if (u === '/v1/querybatch') {
      const qs = JSON.parse(body).queries as { package: { name: string; ecosystem: string }; version: string }[];
      return send(res, 200, { results: qs.map((q) => (q.package.name === 'langchain' ? { vulns: [{ id: 'GHSA-aaa' }], next_page_token: 'tok1' } : q.package.name === 'left-pad' ? { vulns: [{ id: 'GHSA-gone' }] } : {})) });
    }
    if (u === '/v1/query') { const b = JSON.parse(body); return send(res, 200, b.page_token === 'tok1' ? { vulns: [{ id: 'GHSA-bbb' }] } : {}); }
    if (u === '/v1/vulns/GHSA-aaa') return send(res, 200, { id: 'GHSA-aaa', aliases: ['CVE-2024-2001'], severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }], affected: [{ package: { name: 'langchain', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '0.0.325' }] }] }] });
    if (u === '/v1/vulns/GHSA-bbb') return send(res, 200, { id: 'GHSA-bbb', aliases: [], database_specific: { severity: 'MODERATE' }, affected: [{ package: { name: 'langchain', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0.0.100' }, { last_affected: '0.0.200' }] }] }] });
    send(res, 404, { code: 5 });
  });
  const epss = await fake((req, _b, res) => { const ids = new URL(req.url!, 'http://x').searchParams.get('cve')!.split(','); send(res, 200, { data: ids.map((cve) => ({ cve, epss: cve === 'CVE-2024-2001' ? '0.42' : '0.01' })) }); });
  try {
    const admin = await fx.user(fx.tenants.a, ['owner'], 'u_admin');
    const dev = await fx.device(fx.tenants.a);
    await fx.api('POST', '/v2/devices/self/sensor-state', { device: dev, body: REPORT([{ name: 'py:langchain', version: '0.0.150', ecosystem: 'PyPI' }, { name: 'npm:left-pad', version: '1.0.0', ecosystem: 'npm' }, { name: 'Some App', version: '2.0' }]) });
    const st = await fx.db.tx(fx.tenants.a, (q) => syncAdvisoryFeeds(q, { fetch, now: fx.clock.now, sleep: async () => {}, osv: { url: osv.url }, epss: { url: epss.url } }));
    const o = st!.find((s) => s.source === 'osv')!;
    assert.equal(o.advisories, 2);
    assert.equal(o.errors.length, 1);
    assert.match(o.errors[0]!, /GHSA-gone/);
    assert.equal(st!.find((s) => s.source === 'epss')!.advisories, 1, 'only CVE ids have EPSS scores; the GHSA-only record keeps 0');
    // OSV was asked only about packages with an ecosystem, using the bare name
    const asked = JSON.parse(osv.calls.find((c) => c.url === '/v1/querybatch')!.body).queries.map((q: any) => `${q.package.ecosystem}:${q.package.name}`);
    assert.deepEqual(asked, ['PyPI:langchain', 'npm:left-pad']);
    const v = (await fx.api('GET', '/v2/vulnerabilities', { token: admin.token })).body.items;
    // 0.0.150 is past the fix of GHSA-aaa (0.0.325 is the fix, so 0.0.150 IS affected) and inside GHSA-bbb's inclusive range
    assert.deepEqual(v.map((x: any) => x.cve_id).sort(), ['CVE-2024-2001', 'GHSA-bbb']);
    assert.equal(v.find((x: any) => x.cve_id === 'CVE-2024-2001').epss, 0.42);
    assert.equal(v.find((x: any) => x.cve_id === 'CVE-2024-2001').software, 'py:langchain');
    assert.equal(v.find((x: any) => x.cve_id === 'GHSA-bbb').cvss, 5);
    // an unreachable source fails alone: the other still records its result
    const dead = await fx.db.tx(fx.tenants.a, (q) => syncAdvisoryFeeds(q, { fetch, now: fx.clock.now + 2 * 86_400_000, sleep: async () => {}, osv: { url: 'http://127.0.0.1:1' }, epss: { url: epss.url } }));
    assert.ok(dead!.find((s) => s.source === 'osv')!.errors[0]!.length > 0);
    assert.equal(dead!.find((s) => s.source === 'epss')!.errors.length, 0);
    assert.equal((await fx.db.tx(fx.tenants.a, (q) => readFeedStatus(q))).length, 2);
  } finally { await osv.close(); await epss.close(); await fx.close(); }
});

test('range bounds are exact on both ends: the boundary version is in or out as the source says (start including/excluding, end excluding/including, last_affected)', async () => {
  const { matchVulns } = await import('../src/sensor/posture.ts');
  const hit = (range: Record<string, unknown>, version: string) => matchVulns([{ name: 'p', version }], [{ cve_id: 'CVE-1', name: 'p', ranges: [{ introduced: '0', fixed: null, ...range } as never], cvss: 5, epss: 0, kev: false }]).length === 1;
  // versionStartIncluding 1.0.0 .. versionEndExcluding 2.0.0
  const a = { introduced: '1.0.0', fixed: '2.0.0' };
  assert.deepEqual(['0.9.9', '1.0.0', '1.5.0', '1.9.9', '2.0.0'].map((v) => hit(a, v)), [false, true, true, true, false]);
  // versionStartExcluding 1.0.0 .. versionEndExcluding 2.0.0: 1.0.0 itself is out
  const b = { introduced: '1.0.0', introduced_exclusive: true, fixed: '2.0.0' };
  assert.deepEqual(['1.0.0', '1.0.1', '1.9.9', '2.0.0'].map((v) => hit(b, v)), [false, true, true, false]);
  // versionStartIncluding 1.0.0 .. versionEndIncluding 2.0.0: 2.0.0 itself is in, 2.0.1 out
  const c = { introduced: '1.0.0', fixed: null, last_affected: '2.0.0' };
  assert.deepEqual(['0.9.9', '1.0.0', '2.0.0', '2.0.1'].map((v) => hit(c, v)), [false, true, true, false]);
  // versionStartExcluding 1.0.0 .. versionEndIncluding 2.0.0: both boundaries are the other way round
  const d = { introduced: '1.0.0', introduced_exclusive: true, fixed: null, last_affected: '2.0.0' };
  assert.deepEqual(['1.0.0', '1.0.1', '2.0.0', '2.0.1'].map((v) => hit(d, v)), [false, true, true, false]);
  // open end after an exclusive start: everything above the start
  assert.deepEqual(['1.0.0', '1.0.1', '9.0'].map((v) => hit({ introduced: '1.0.0', introduced_exclusive: true }, v)), [false, true, true]);
  // an exact-version CPE is a closed range of one version
  assert.deepEqual(['2.0', '2.1', '2.2'].map((v) => hit({ introduced: '2.1', last_affected: '2.1' }, v)), [false, true, false]);
  // and the NVD converter produces exactly those shapes
  const c2 = { vendor: 'a', product: 'p', inferred: false };
  const conv = (m: Record<string, string>) => nvdToAdvisories([{ id: 'CVE-1', configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:a:p:*:*:*:*:*:*:*:*', ...m }] }] }] }], c2, 'p')[0]!.ranges[0];
  assert.deepEqual(conv({ versionStartExcluding: '1.0', versionEndExcluding: '2.0' }), { introduced: '1.0', introduced_exclusive: true, fixed: '2.0' });
  assert.deepEqual(conv({ versionStartIncluding: '1.0', versionEndIncluding: '2.0' }), { introduced: '1.0', fixed: null, last_affected: '2.0' });
  assert.deepEqual(conv({ versionStartExcluding: '1.0', versionEndIncluding: '2.0' }), { introduced: '1.0', introduced_exclusive: true, fixed: null, last_affected: '2.0' });
  assert.deepEqual(conv({ versionStartExcluding: '1.0' }), { introduced: '1.0', introduced_exclusive: true, fixed: null });
  // the server accepts the exclusive flag in an imported bundle
  const { advisoryImport } = await import('../src/contracts/fleet-sensor.ts');
  assert.ok(advisoryImport.safeParse({ advisories: [{ cve_id: 'CVE-1', name: 'p', ranges: [{ introduced: '1', introduced_exclusive: true, fixed: '2' }], cvss: 1, epss: 0, kev: false }], reason: 'x' }).success);
});
