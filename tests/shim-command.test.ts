// MCP shim command per execution context (remediation 2026-12-02): the bundled desktop main has no import.meta, and the
// packaged app ships no CLI, so the entry point decides; without a shim, config rewriting is refused, never broken.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { shimCommand } from '../src/supply/mcp.ts';
import { withEngine } from './helpers.ts';

const admin = { actor: { type: 'user' as const, id: 'owner', role: 'admin', via: 'desktop' as const }, reason: 'test' };
const original = { mcpServers: { files: { command: 'npx', args: ['-y', '@acme/files'] } } };

test('shimCommand: CLI, source-built desktop, packaged desktop and env overrides', () => {
  assert.deepEqual(shimCommand({}, '/repo/src/cli.ts'), { command: 'node', args: ['/repo/src/cli.ts'] }, 'CLI / source build');
  assert.equal(shimCommand({}, null), null, 'packaged: no CLI, no shim');
  assert.deepEqual(shimCommand({ CORTEXTRACE_CLI: '/opt/ct/cli.ts' }, null), { command: 'node', args: ['/opt/ct/cli.ts'] }, 'override enables packaged');
  assert.deepEqual(shimCommand({ CORTEXTRACE_CLI: '/opt/ct/cli.ts', CORTEXTRACE_CLI_NODE: '/usr/bin/node24' }, '/repo/src/cli.ts'), { command: '/usr/bin/node24', args: ['/opt/ct/cli.ts'] });
  assert.deepEqual(shimCommand({ CORTEXTRACE_CLI: '', CORTEXTRACE_CLI_NODE: '' }, '/repo/src/cli.ts'), { command: 'node', args: ['/repo/src/cli.ts'] }, 'empty env values are ignored');
});

test('no shim in this build: rewrite refuses and leaves the config untouched; auto mode never wraps; restore still works', async () => {
  // a config wrapped earlier by a build that had the shim
  let wrapped = '';
  await withEngine((e) => {
    const f = join(e.home, '.cursor', 'mcp.json');
    mkdirSync(join(e.home, '.cursor'), { recursive: true });
    writeFileSync(f, JSON.stringify(original));
    e.supply.discover();
    assert.deepEqual(e.supply.rewrite(f, null, admin).wrapped, ['files']);
    wrapped = readFileSync(f, 'utf8');
  });
  await withEngine((e) => {
    const f = join(e.home, '.cursor', 'mcp.json');
    mkdirSync(join(e.home, '.cursor'), { recursive: true });
    writeFileSync(f, JSON.stringify(original));
    e.supply.discover();
    assert.throws(() => e.supply.rewrite(f, null, admin), /unavailable/);
    assert.deepEqual(JSON.parse(readFileSync(f, 'utf8')), original, 'config not modified');
    e.config.update({ mcp: { rewrite_configs: 'auto' } }, admin);
    assert.doesNotThrow(() => e.supply.discover());
    assert.deepEqual(JSON.parse(readFileSync(f, 'utf8')), original, 'auto mode does not wrap without a shim');
    writeFileSync(f, wrapped);
    assert.deepEqual(e.supply.restore(f, null, admin).wrapped, ['files']);
    assert.deepEqual(JSON.parse(readFileSync(f, 'utf8')).mcpServers.files, original.mcpServers.files, 'restore unwraps to the original');
  }, { shim: null });
});
