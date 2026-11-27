import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SessionRedactor, type OutboundSettings } from '../src/egress/outbound.ts';
import { verhoeffValid as verhoeffOk } from '../src/core/pii.ts';

const settings = (o: Partial<OutboundSettings> = {}): OutboundSettings => ({ modes: {}, custom: [], reversible: false, ...o });
const AWS = 'AKIAIOSFODNN7EXAMPLE';
const GH = `ghp_${'a1B2c3D4e5'.repeat(4)}`;

test('item 8: secrets and PII get stable typed placeholders; values never appear in the output', () => {
  const r = new SessionRedactor(() => settings());
  const a = r.redact(`key=${AWS} token ${GH} mail me at dev@example.com`);
  assert.ok(!a.text.includes(AWS) && !a.text.includes(GH) && !a.text.includes('dev@example.com'));
  assert.match(a.text, /\[REDACTED:aws_access_key:[0-9a-f]{4}\]/);
  assert.match(a.text, /\[REDACTED:email:[0-9a-f]{4}\]/);
  const b = r.redact(`again ${AWS}`);
  assert.equal(b.hits[0]!.placeholder, a.hits.find((h) => h.type === 'aws_access_key')!.placeholder, 'same value, same placeholder within a session');
  const other = new SessionRedactor(() => settings()).redact(AWS);
  assert.notEqual(other.hits[0]!.placeholder, b.hits[0]!.placeholder, 'not linkable across sessions');
});

test('item 8: modes per detector: block refuses the request, log_only keeps the value but records it', () => {
  const r = new SessionRedactor(() => settings({ modes: { github_token: 'block', email: 'log_only' } }));
  const out = r.redact(`${GH} and dev@example.com`);
  assert.equal(out.blocked, true);
  assert.ok(out.text.includes('dev@example.com'));
  assert.deepEqual(out.hits.map((h) => [h.type, h.mode]).sort(), [['email', 'log_only'], ['github_token', 'block']]);
});

test('item 8: custom detectors (RE2-subset regexes only)', () => {
  const r = new SessionRedactor(() => settings({ custom: [{ name: 'employee_id', regex: 'EMP-\\d{6}', mode: 'redact' }, { name: 'evil', regex: '(a+)+$', mode: 'redact' }] }));
  const out = r.redact('badge EMP-123456 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!');
  assert.match(out.text, /\[REDACTED:custom_employee_id:[0-9a-f]{4}\]/);
  assert.equal(out.hits.length, 1, 'unsafe custom regex is ignored');
});

test('item 8: a secret split across stream chunks is still redacted', () => {
  const r = new SessionRedactor(() => settings());
  const hits: string[] = [];
  const s = r.stream((h) => hits.push(...h.map((x) => x.type)));
  const body = `{"messages":[{"role":"user","content":"deploy with ${GH} now ${'.'.repeat(3000)} end ${AWS}"}]}`;
  let sent = '';
  for (let i = 0; i < body.length; i += 7) sent += s.push(body.slice(i, i + 7));
  sent += s.end();
  assert.ok(!sent.includes(GH) && !sent.includes(AWS), 'no secret leaks through chunk boundaries');
  assert.deepEqual(hits.sort(), ['aws_access_key', 'github_token']);
  assert.equal(sent.replace(/\[REDACTED:[a-z_]+:[0-9a-f]{4}\]/g, 'X'), body.replace(GH, 'X').replace(AWS, 'X'));
});

test('item 8: reversible mode restores only this session\'s placeholders, also in streamed responses', () => {
  const r = new SessionRedactor(() => settings({ reversible: true }));
  const out = r.redact(`use ${AWS}`);
  const ph = out.hits[0]!.placeholder;
  assert.equal(r.rehydrate(`the key ${ph} works`), `the key ${AWS} works`);
  assert.equal(r.rehydrate('[REDACTED:aws_access_key:ffff]'), '[REDACTED:aws_access_key:ffff]', 'unknown placeholder untouched');
  const s = r.rehydrateStream();
  const resp = `data: {"text":"key is ${ph}."}\n\n`;
  let got = '';
  for (let i = 0; i < resp.length; i += 3) got += s.push(resp.slice(i, i + 3));
  got += s.end();
  assert.equal(got, resp.replace(ph, AWS));
  const off = new SessionRedactor(() => settings({ reversible: false }));
  const ph2 = off.redact(AWS).hits[0]!.placeholder;
  assert.equal(off.rehydrate(ph2), ph2, 'not reversible: nothing kept in memory');
});

test('item 8: redaction adds under 5 ms p95 for 32 KB bodies', () => {
  const r = new SessionRedactor(() => settings());
  const filler = 'The quick brown fox jumps over the lazy dog. '.repeat(700).slice(0, 32 * 1024 - 200);
  const body = `${filler} contact dev@example.com key ${AWS}`;
  const lat: number[] = [];
  for (let i = 0; i < 200; i++) { const t = performance.now(); r.redact(body); lat.push(performance.now() - t); }
  lat.sort((a, b) => a - b);
  const p95 = lat[Math.floor(lat.length * 0.95)]!;
  assert.ok(p95 < 5, `p95 ${p95.toFixed(2)} ms`);
});

test('item 8: a 500-sample corpus of real-format fake secrets and personal data is fully redacted', () => {
  const r = new SessionRedactor(() => settings());
  const hex = (i: number, n: number) => (i.toString(36).toUpperCase() + 'Q'.repeat(n)).slice(0, n);
  const verhoeff = (b: string) => { for (let c = 0; c <= 9; c++) if (verhoeffOk(b + c)) return b + c; return b; };
  const samples: string[] = [];
  for (let i = 0; i < 60; i++) samples.push(`AKIA${hex(i * 7919, 16).replace(/[^0-9A-Z]/g, 'Z')}`);
  for (let i = 0; i < 60; i++) samples.push(`ghp_${(i.toString(36) + 'aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5').slice(0, 36)}`);
  for (let i = 0; i < 50; i++) samples.push(`sk-ant-api03-${(i.toString(36) + 'xYz012345678901234567890abc').slice(0, 30)}`);
  for (let i = 0; i < 50; i++) samples.push(`xoxb-${1000 + i}-${(i.toString(36) + 'abcdefghijkl').slice(0, 12)}`);
  for (let i = 0; i < 40; i++) samples.push(`AIza${(i.toString(36) + 'SyA1234567890abcdefghijklmnopqrstuv').slice(0, 35)}`);
  for (let i = 0; i < 60; i++) samples.push(`dev${i}@corp${i % 9}.example.com`);
  for (let i = 0; i < 60; i++) samples.push(verhoeff(String(40000000000 + i * 1234577).slice(0, 11)));
  for (let i = 0; i < 60; i++) samples.push(`+91 98${String(100 + i).padStart(3, '0')} ${String(20000 + i)}`);
  for (let i = 0; i < 60; i++) samples.push(`ABC${'PCHFT'[i % 5]}Y${String(2000 + i)}K`);
  assert.equal(samples.length, 500);
  const leaked = samples.filter((v) => r.redact(`payload: ${v} end`).text.includes(v));
  assert.deepEqual(leaked, []);
});

test('item 8: values delivered by the broker are redacted even without a known format', () => {
  const r = new SessionRedactor(() => settings());
  r.addKnown('plain-db-password-42');
  const out = r.redact('connect with plain-db-password-42 please');
  assert.match(out.text, /\[REDACTED:broker_secret:[0-9a-f]{4}\]/);
  r.removeKnown('plain-db-password-42');
  assert.equal(r.redact('plain-db-password-42').hits.length, 0);
});
