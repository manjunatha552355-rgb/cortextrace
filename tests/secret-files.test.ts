// tokens.json, ingest.header, control.token (and device.json) must be readable by the current user only.
// Windows: an explicit, non-inherited DACL limited to the current user, SYSTEM and Administrators. POSIX: mode 0600.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { statSync, writeFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { startRuntime } from '../src/runtime.ts';
import { currentUserSid, WINDOWS_ALLOWED_SIDS } from '../src/core/engine.ts';
import { tempDir } from './helpers.ts';
import { winPsEnv } from '../src/collectors/os.ts';

const FILES = ['tokens.json', 'ingest.header', 'control.token', 'device.json'];

function windowsAcl(file: string): { protected: boolean; sids: string[] } {
  const ps = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = `$a = Get-Acl -LiteralPath $env:CT_FILE; [pscustomobject]@{ protected = $a.AreAccessRulesProtected; sids = @($a.Access | ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }) } | ConvertTo-Json -Compress`;
  const out = execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', windowsHide: true, env: winPsEnv({ CT_FILE: file }) });
  const r = JSON.parse(out);
  return { protected: r.protected, sids: [].concat(r.sids) };
}

test('secret files are user-only (explicit ACL on Windows, 0600 on POSIX)', async () => {
  const t = tempDir('ct-secret-');
  const home = mkdtempSync(join(tmpdir(), 'ct-home-'));
  mkdirSync(t.dir, { recursive: true });
  const port = 20000 + Math.floor(Math.random() * 20000);
  writeFileSync(join(t.dir, 'config.json'), JSON.stringify({ api: { port }, monitoring: { otlp: { enabled: false } } }));
  const rt = await startRuntime({ dataDir: t.dir, collectors: false, home, headless: true });
  try {
    const allowed = new Set([currentUserSidSafe(), ...WINDOWS_ALLOWED_SIDS]);
    for (const name of FILES) {
      const file = join(t.dir, name);
      if (process.platform === 'win32') {
        const acl = windowsAcl(file);
        assert.equal(acl.protected, true, `${name}: inheritance must be disabled (explicit ACL)`);
        assert.ok(acl.sids.length > 0, `${name}: has an ACL`);
        const others = acl.sids.filter((s) => !allowed.has(s));
        assert.deepEqual(others, [], `${name}: principals other than the user, SYSTEM and Administrators have access: ${others.join(', ')}`);
        assert.ok(acl.sids.includes(currentUserSidSafe()), `${name}: the current user can read it`);
      } else {
        assert.equal(statSync(file).mode & 0o777, 0o600, `${name}: mode`);
      }
    }
  } finally {
    await rt.stop();
    t.cleanup();
    rmSync(home, { recursive: true, force: true });
  }
});

function currentUserSidSafe() {
  return process.platform === 'win32' ? currentUserSid() : '';
}
