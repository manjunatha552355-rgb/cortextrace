import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyLoginItem } from '../src/main/login-item.ts';

/** Windows semantics, checked against Electron 44: the item reads as on only when the args match the registered command line. */
function fakeApp(isPackaged = true) {
  let item: string | null = null, writes = 0;
  return {
    isPackaged,
    getLoginItemSettings: (o?: { args?: string[] }) => ({ openAtLogin: item !== null && item === (o?.args ?? []).join(' ') }),
    setLoginItemSettings: (s: { openAtLogin?: boolean; args?: string[] }) => { writes++; item = s.openAtLogin ? (s.args ?? []).join(' ') : null; },
    get item() { return item; }, get writes() { return writes; },
  };
}
const apply = (a: ReturnType<typeof fakeApp>, want: boolean, platform: NodeJS.Platform = 'win32') => applyLoginItem(a as never, want, platform);

test('start at login: turning it off removes the item, and an unchanged setting writes nothing', () => {
  const a = fakeApp();
  apply(a, true);
  assert.equal(a.item, '--hidden');
  apply(a, true);
  assert.equal(a.writes, 1);
  apply(a, false);
  assert.equal(a.item, null);
  apply(a, false);
  assert.equal(a.writes, 2);
});

test('start at login: a development run and Linux never register an item', () => {
  const dev = fakeApp(false), linux = fakeApp();
  apply(dev, true); apply(linux, true, 'linux');
  assert.equal(dev.writes + linux.writes, 0);
});
