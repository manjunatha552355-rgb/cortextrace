import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { hasCommand } from '../src/sandbox/sandbox.ts';

test('hasCommand finds commands on PATH in-process (PATHEXT on Windows, case-insensitive Path key), and only files', () => {
  const d = mkdtempSync(join(tmpdir(), 'ct-hascmd-'));
  writeFileSync(join(d, 'bwrap'), '');
  writeFileSync(join(d, 'powershell.EXE'), '');
  mkdirSync(join(d, 'adir'));
  // POSIX PATH entries are ':'-separated, so a Windows temp dir ("C:\...") cannot be one: check that branch on POSIX hosts (CI runs both)
  if (process.platform !== 'win32') {
    assert.equal(hasCommand('bwrap', { PATH: `/nowhere:${d}` }, 'linux'), true);
    assert.equal(hasCommand('missing', { PATH: d }, 'linux'), false);
    assert.equal(hasCommand('adir', { PATH: d }, 'linux'), false, 'a directory is not a command');
  }
  assert.equal(hasCommand('adir', { Path: d }, 'win32'), false, 'a directory is not a command');
  assert.equal(hasCommand('missing', { Path: d }, 'win32'), false);
  assert.equal(hasCommand('powershell', { Path: `C:\\nowhere;${d}`, PATHEXT: '.COM;.EXE' }, 'win32'), true);
  assert.equal(hasCommand('powershell.EXE', { Path: d }, 'win32'), true, 'an explicit extension is used as is');
  assert.equal(hasCommand('bwrap', {}, 'linux'), false, 'no PATH, nothing found');
});

test('hasCommand on the real system does not block for long', () => {
  const t = performance.now();
  hasCommand(process.platform === 'win32' ? 'powershell.exe' : 'sh');
  assert.ok(performance.now() - t < 500, `took ${performance.now() - t} ms`);
});
