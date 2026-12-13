// WS-H item 62 acceptance (structural part): the Atomic Red Team mapping covers >= 50 ATT&CK techniques, each with
// sensor telemetry that the sensor can produce and a detection rule that fires on it and not on developer noise.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ATOMIC_MAP, ENDPOINT_RULES, matchEndpointRules } from '../src/sensor/attack-map.ts';
import { SENSOR_EVENT_KINDS } from '../src/contracts/sensor.ts';
import { toEngineEvent } from '../src/sensor/link.ts';
import { payloadProblems } from '../src/core/schema/payloads.ts';

test('Atomic Red Team mapping: >= 50 distinct techniques across the three OSes, every rule fires on its telemetry', () => {
  const techniques = new Set(ATOMIC_MAP.map((m) => m.technique));
  assert.ok(techniques.size >= 50, `only ${techniques.size} techniques`);
  assert.equal(techniques.size, ATOMIC_MAP.length, 'one row per technique');
  for (const os of ['windows', 'macos', 'linux'] as const) assert.ok(ATOMIC_MAP.filter((m) => m.os.includes(os)).length >= 20, `${os} coverage`);
  assert.equal(new Set(ENDPOINT_RULES.map((r) => r.id)).size, ENDPOINT_RULES.length, 'unique rule ids');
  for (const m of ATOMIC_MAP) {
    assert.match(m.technique, /^T\d{4}(\.\d{3})?$/);
    assert.ok(m.atomic.length > 3 && m.name.length > 3);
    const schema = SENSOR_EVENT_KINDS[m.rule.kind];
    assert.ok(schema, `${m.technique}: telemetry kind ${m.rule.kind} exists on the wire`);
    const r = schema.safeParse(m.sample);
    assert.ok(r.success, `${m.technique}: sample is valid ${m.rule.kind} telemetry: ${JSON.stringify(r.error?.issues?.slice(0, 2))}`);
    for (const k of Object.keys(m.rule.match)) assert.ok(k in schema.shape, `${m.technique}: rule field ${k} exists in ${m.rule.kind}`);
    const hits = matchEndpointRules(m.rule.kind, m.sample);
    assert.ok(hits.includes(m.rule), `${m.technique}: ${m.rule.id} fires on its sample`);
    // and the engine event carries the technique and the rule label
    const e = toEngineEvent({ event_id: 'e', observed_at_ms: 1, [m.rule.kind]: m.sample });
    assert.ok(e.attack!.includes(m.technique) && e.security_labels!.includes(m.rule.id), m.technique);
    assert.equal(payloadProblems(e.event_type, e.payload), null, `${m.technique}: engine payload valid`);
  }
});

test('endpoint rules stay quiet on everyday developer activity', () => {
  const p = (exe: string, cmdline: string, parent_chain: string[] = []) => ({ pid: 1, ppid: null, exe, sha256: null, signer: 'Developer ID', user: 'dev', cmdline, parent_chain });
  const benign: [string, Record<string, unknown>][] = [
    ['process_start', p('/usr/bin/git', 'git status')], ['process_start', p('/usr/local/bin/node', 'node scripts/build.mjs')],
    ['process_start', p('C:\\Program Files\\nodejs\\npm.cmd', 'npm install --save-dev typescript')], ['process_start', p('/usr/bin/ssh', 'ssh -T git@github.com')],
    ['process_start', p('C:\\Windows\\System32\\cmd.exe', 'cmd.exe /c code .', ['C:\\Windows\\explorer.exe'])], ['process_start', p('/bin/ls', 'ls -la')],
    ['process_start', p('/usr/bin/python3', 'python3 -m pytest -q')], ['process_start', p('/usr/bin/docker', 'docker compose up -d')],
    ['process_start', p('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'powershell -NoProfile -File build.ps1')],
    ['process_start', p('/usr/bin/curl', 'curl -fsSL https://registry.npmjs.org/zod')], ['process_start', p('/usr/bin/zip', 'zip -r dist.zip dist')],
    ['file_activity', { pid: 1, op: 'modify', path: '/home/dev/src/app/index.ts', new_path: null, sha256: null, entropy: 4.1 }],
    ['file_activity', { pid: 1, op: 'delete', path: '/tmp/build-cache/x.o', new_path: null, sha256: null, entropy: null }],
    ['registry_change', { pid: 1, key: 'HKCU\\Software\\Microsoft\\VSCode', value_name: 'Theme', op: 'set' }],
    ['image_load', { pid: 1, path: 'C:\\Windows\\System32\\kernel32.dll', sha256: null, signer: 'Microsoft Windows' }],
    ['dns_query', { pid: 1, name: 'github.com', qtype: 'A', answers: ['140.82.112.3'] }],
    ['network_connect', { pid: 1, direction: 'outbound', remote_ip: '140.82.112.3', remote_port: 443, protocol: 'tcp', host: 'github.com', bytes_out: 2048 }],
    ['extension_change', { browser: 'chrome', ext_id: 'x'.repeat(32), version: '2.1', change: 'updated', permissions: ['storage'] }],
    ['usb', { action: 'mounted', device_class: 'mass_storage', vendor_id: null, product_id: null, serial_sha256: null, files_count: 0, bytes: 0 }],
  ];
  for (const [kind, body] of benign) assert.deepEqual(matchEndpointRules(kind as never, body).map((r) => r.id), [], `${kind} ${JSON.stringify(body).slice(0, 80)}`);
});
