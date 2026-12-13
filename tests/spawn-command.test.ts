// The child of `cortextrace run`, `cortextrace ci` and the MCP shim gets exactly the arguments the person typed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { spawnCommand } from '../src/core/spawn-command.ts';

const ARGS = ['plain', 'two words', 'say "hi"', 'a&b|c>d<e', '100%', '%PATH%', '^caret', 'bang!', 'C:\\dir with space\\', 'back\\"slash', '', "it's", '(x);y,z=*?', 'nul & echo injected'];
const run = (cmd: string, args: string[], env: NodeJS.ProcessEnv) => new Promise<{ code: number | null; out: string }>((res, rej) => {
  const c = spawnCommand(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; c.stdout!.on('data', (d) => { out += d; }); c.stderr!.on('data', (d) => { out += d; });
  c.on('error', rej); c.on('close', (code) => res({ code, out }));
});

test('arguments arrive unchanged: a program, and on Windows a .cmd file as npm installs it', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ct spawn & ')); // a folder with a space and an ampersand
  try {
    const js = join(dir, 'echo.cjs');
    writeFileSync(js, 'console.log(JSON.stringify(process.argv.slice(2))); process.exit(7)');
    const direct = await run(process.execPath, [js, ...ARGS], process.env);
    assert.deepEqual([direct.code, JSON.parse(direct.out)], [7, ARGS]);
    if (process.platform !== 'win32') return;
    const bin = join(dir, 'bin'); mkdirSync(bin);
    writeFileSync(join(bin, 'mytool.cmd'), `@ECHO off\r\n"${process.execPath}" "%~dp0\\..\\echo.cjs" %*\r\n`);
    const env = { ...process.env }; const key = Object.keys(env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH';
    env[key] = `${bin}${delimiter}${env[key]}`;
    const shim = await run('mytool', ARGS, env);
    assert.deepEqual([shim.code, JSON.parse(shim.out)], [7, ARGS], 'found on PATH without its extension');
    assert.throws(() => spawnCommand('mytool', ['a\nb'], { env }), /line break/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a command that does not exist reports an error instead of crashing', async () => {
  await assert.rejects(run('ct-no-such-command', [], process.env), /ENOENT/);
});
