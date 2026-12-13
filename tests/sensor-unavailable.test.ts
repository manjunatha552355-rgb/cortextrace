// macOS without paid Apple entitlements (no Endpoint Security / system extension) and any host without the privileged
// sensor installed: the channel must refuse quietly ("unavailable"), never throw, and stop cleanly.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { SensorClient, defaultPeerCheck } from '../src/sensor/client.ts';
import { SENSOR_ENDPOINTS } from '../src/contracts/sensor.ts';

test('missing sensor endpoint is reported as unavailable, not a crash', async () => {
  const endpoint = process.platform === 'win32' ? '\\.\pipe\cortextrace-absent-test' : join(tmpdir(), `ct-absent-${process.pid}.sock`);
  const client = new SensorClient({ endpoint, sensorKeys: new Map(), deviceId: 'd', osUser: 'u', engineVersion: '2.0.0', reconnectMs: 20 });
  let refused: string | null = null;
  client.on('refused', (r: string) => { refused = r; });
  client.start();
  if (process.platform !== 'win32') {
    if (!refused) await once(client, 'refused');
    assert.match(refused!, /unavailable/);
    assert.equal(defaultPeerCheck(endpoint)?.startsWith('sensor endpoint unavailable'), true);
  } else await new Promise((r) => setTimeout(r, 100));
  client.stop();
  assert.equal(client.state, 'closed');
});

test('default macOS endpoint path is a root-owned location the app only reads', () => {
  assert.equal(SENSOR_ENDPOINTS.macos, '/var/run/cortextrace/sensor.sock');
});
