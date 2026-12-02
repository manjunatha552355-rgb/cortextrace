import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findPii, verhoeffValid, luhnValid, ibanValid } from '../src/core/pii.ts';

/** Appends a Verhoeff check digit, to build valid fake Aadhaar numbers. */
function withVerhoeff(base11: string): string {
  for (let c = 0; c <= 9; c++) if (verhoeffValid(base11 + c)) return base11 + c;
  throw new Error('unreachable');
}
function withLuhn(base: string): string {
  for (let c = 0; c <= 9; c++) if (luhnValid(base + c)) return base + c;
  throw new Error('unreachable');
}

test('item 8: checksums', () => {
  assert.ok(verhoeffValid('2363'), 'Verhoeff reference vector 236 -> 3');
  assert.ok(luhnValid('4111111111111111'));
  assert.ok(!luhnValid('4111111111111112'));
  assert.ok(ibanValid('GB82 WEST 1234 5698 7654 32'));
  assert.ok(ibanValid('DE89370400440532013000'));
  assert.ok(!ibanValid('GB82 WEST 1234 5698 7654 33'));
});

test('item 8: Aadhaar checksum avoids false hits on random 12-digit numbers', () => {
  const valid = withVerhoeff('23456789012');
  assert.deepEqual(findPii(`aadhaar ${valid.slice(0, 4)} ${valid.slice(4, 8)} ${valid.slice(8)} end`).map((h) => h.id), ['aadhaar']);
  // random 12-digit numbers starting 2-9: roughly 1 in 10 pass Verhoeff by chance, the rest must not be flagged as Aadhaar
  let seed = 42;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  let falseHits = 0, checksumValid = 0;
  for (let i = 0; i < 2000; i++) {
    const n = String(2 + Math.floor(rnd() * 8)) + Array.from({ length: 11 }, () => Math.floor(rnd() * 10)).join('');
    if (verhoeffValid(n)) { checksumValid++; continue; }
    if (findPii(`id ${n} x`).some((h) => h.id === 'aadhaar')) falseHits++;
  }
  assert.equal(falseHits, 0, 'numbers failing the checksum are never reported as Aadhaar');
  assert.ok(checksumValid < 300, 'only about 10% of random numbers pass the checksum');
});

test('item 8: corpus of fake personal data is fully detected', () => {
  const corpus: [string, string][] = [];
  for (let i = 0; i < 60; i++) corpus.push([`user${i}@example${i % 7}.co.in`, 'email']);
  for (let i = 0; i < 60; i++) corpus.push([withVerhoeff(String(30000000000 + i * 1234567).slice(0, 11)), 'aadhaar']);
  for (let i = 0; i < 60; i++) corpus.push([`ABC${'PCHFT'[i % 5]}X${String(1000 + i).padStart(4, '0')}Z`, 'pan']);
  for (let i = 0; i < 60; i++) corpus.push([withLuhn(`411111${String(100000000 + i * 7919).slice(0, 9)}`), 'card']);
  for (let i = 0; i < 60; i++) corpus.push([`+91 9${String(800000000 + i * 1777).slice(0, 4)} ${String(10000 + i).padStart(5, '0')}`, 'phone']);
  for (let i = 0; i < 40; i++) corpus.push([`+44 20 7946 ${String(1000 + i)}`, 'phone']);
  for (let i = 0; i < 60; i++) corpus.push([`10.${i % 255}.${(i * 3) % 255}.${(i * 7) % 255}`, 'ipv4']);
  corpus.push(['GB82 WEST 1234 5698 7654 32', 'iban'], ['DE89370400440532013000', 'iban'], ['2001:0db8:85a3:0000:0000:8a2e:0370:7334', 'ipv6']);
  let missed: string[] = [];
  for (const [v, id] of corpus) {
    const hits = findPii(`before ${v} after`);
    if (!hits.some((h) => h.id === id && h.value.replace(/\s/g, '') === v.replace(/\s/g, ''))) missed.push(`${id}: ${v} -> ${JSON.stringify(hits.map((h) => [h.id, h.value]))}`);
  }
  assert.deepEqual(missed, []);
  assert.ok(corpus.length >= 300);
});

test('item 8: ordinary text is not flagged', () => {
  const benign = ['version 1.2.3.4-beta', 'order #2024-11-25', 'took 12345 ms', 'port 47631', 'commit 3f9a2b1', 'the year 2026 and 1999', 'CSS #ff00ff', 'npm i react@19.3.0'];
  for (const t of benign) assert.deepEqual(findPii(t).filter((h) => h.id !== 'ipv4'), [], t);
});
