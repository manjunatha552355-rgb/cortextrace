// Root cause of the M6 gate quit overrun: a background inventory scan (reg query /s, Get-AppxPackage, 15 s each) kept
// Integrations.stop() waiting past the app's 15 s quit bound, so the final audit anchor was never written.
import test from 'node:test';
import assert from 'node:assert/strict';
import { hostProbe, InventoryService } from '../src/integrations/inventory.ts';

test('inventory: aborting the probe kills a running command at once', async () => {
  const ac = new AbortController();
  const p = hostProbe(undefined, undefined, ac.signal);
  const t0 = Date.now();
  const out = p.exec(process.execPath, ['-e', 'setInterval(() => {}, 1000)']);
  setTimeout(() => ac.abort(), 200);
  assert.equal(await out, '');
  assert.ok(Date.now() - t0 < 5000, `exec returned after ${Date.now() - t0} ms`);
});

test('inventory: a scan that finishes after shutdown writes nothing', async () => {
  let wrote = false;
  const probe = { ...hostProbe('linux', '/nonexistent-home'), readDir: () => [], exists: () => false, exec: async () => '' };
  const svc = new InventoryService({
    db: () => ({ prepare: () => ({ run: () => { wrote = true; } }) }) as never,
    deviceId: 'd1', now: () => 0, probe: () => probe, audit: () => null, stopped: () => true,
    extra: () => [{ kind: 'mcp_server', name: 'github', path: null }],
  });
  const r = await svc.scanDevice();
  assert.equal(r.items, 0);
  assert.ok(r.errors.includes('stopped'));
  assert.equal(wrote, false);
});
