// Lifecycle and SQLite recovery check (Windows): tray close, `--quit`, restart, hard-kill recovery, `--quit` with nothing
// running, orphan processes, integrity. Isolated: temporary data dir and agent home, never the real profile.
// Usage: node scripts/lifecycle-check.mjs [--app <packaged exe>]   (default: source build, run `npm run build` first)
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, statSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { DatabaseSync } from 'node:sqlite';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const appArg = process.argv.indexOf('--app');
const exe = appArg > 0 ? process.argv[appArg + 1] : createRequire(import.meta.url)('electron');
const baseArgs = appArg > 0 ? [] : [root];
const exeName = exe.split(/[\\/]/).pop();
const home = mkdtempSync(join(tmpdir(), 'ct-life-home-'));
const agentHome = mkdtempSync(join(tmpdir(), 'ct-life-agents-'));
const port = 47700 + Math.floor(Math.random() * 200);
writeFileSync(join(home, 'config.json'), JSON.stringify({
  api: { port }, ui: { onboarded: true, minimize_to_tray: true },
  monitoring: { otlp: { port: port + 1 }, process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: false } },
}));
const env = { ...process.env, CORTEXTRACE_HOME: home, CORTEXTRACE_AGENT_HOME: agentHome };
delete env.ELECTRON_RUN_AS_NODE;
const base = `http://127.0.0.1:${port}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const check = (name, ok, detail = '') => { results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`); };

const start = (...args) => { const p = spawn(exe, [...baseArgs, ...args], { env, stdio: 'ignore' }); p.exitedP = new Promise((r) => p.on('exit', (c) => r(c))); return p; };
async function health(ms = 30_000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(250)) {
    try { const r = await fetch(`${base}/v1/health`); if (r.ok) return await r.json(); } catch { /* not up */ }
  }
  return null;
}
const within = (p, ms) => Promise.race([p, sleep(ms).then(() => 'timeout')]);
// processes of this isolated instance (every Electron child carries --user-data-dir=<home>\electron)
const ours = () => {
  const out = execFileSync('powershell', ['-NoProfile', '-Command', `@(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq '${exeName}' -and $_.CommandLine -like '*${home.replace(/'/g, "''")}*' }).Count`], { encoding: 'utf8' });
  return Number(out.trim());
};
async function ingest(session) {
  const tokens = JSON.parse(readFileSync(join(home, 'tokens.json'), 'utf8'));
  const r = await fetch(`${base}/api/v2/events`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` },
    body: JSON.stringify([{ event_version: 2, event_type: 'command_execution', agent_type: 'sdk-agent', session_id: session, payload: { command: 'git status' } }]) });
  return r.status;
}
function inspectDb() {
  const f = join(home, 'cortextrace.db');
  const wal = `${f}-wal`;
  const db = new DatabaseSync(f, { readOnly: true });
  try {
    const integrity = db.prepare('PRAGMA integrity_check').get().integrity_check;
    const sessions = db.prepare("SELECT session_id, COUNT(*) n FROM events WHERE session_id LIKE 'life-%' GROUP BY session_id").all();
    return { integrity, walBytes: existsSync(wal) ? statSync(wal).size : 0, sessions: Object.fromEntries(sessions.map((s) => [s.session_id, s.n])) };
  } finally { db.close(); }
}
const quit = async (p, label) => {
  const q = start('--quit');
  const code = await within(p.exitedP, 20_000);
  await within(q.exitedP, 10_000);
  await sleep(1500);
  check(`${label}: --quit stops the running instance`, code !== 'timeout', `exit=${code}`);
  check(`${label}: no orphan processes`, ours() === 0);
};

try {
  // 1. start in tray mode
  let app = start('--hidden');
  const h = await health();
  check('startup: health endpoint', h?.ok === true, JSON.stringify(h));
  check('startup: ingest accepted', [200, 202].includes(await ingest('life-1')));
  // 2. window close (WM_CLOSE) in tray mode hides instead of quitting
  try { execFileSync('taskkill', ['/PID', String(app.pid)], { stdio: 'ignore' }); } catch { /* no visible window to close */ }
  await sleep(2000);
  check('tray mode: window close keeps the app running', (await health(3000))?.ok === true);
  // 3. graceful quit: queued data flushed, WAL checkpointed, database consistent
  await quit(app, 'graceful quit');
  let db = inspectDb();
  check('graceful quit: integrity_check', db.integrity === 'ok', db.integrity);
  check('graceful quit: event persisted', db.sessions['life-1'] === 1, JSON.stringify(db.sessions));
  check('graceful quit: WAL checkpointed', db.walBytes === 0, `wal=${db.walBytes} bytes`);
  // 4. restart after normal shutdown
  app = start('--hidden');
  check('restart after graceful quit: health', (await health())?.ok === true);
  check('restart: ingest accepted', [200, 202].includes(await ingest('life-2')));
  await sleep(3000); // let the queue commit before the interruption
  // 5. controlled interruption: hard kill, then recovery
  execFileSync('taskkill', ['/F', '/T', '/PID', String(app.pid)], { stdio: 'ignore' });
  await within(app.exitedP, 10_000);
  await sleep(1500);
  check('hard kill: no orphan processes', ours() === 0);
  app = start('--hidden');
  check('restart after hard kill: health', (await health())?.ok === true);
  await quit(app, 'after recovery');
  db = inspectDb();
  check('after recovery: integrity_check', db.integrity === 'ok', db.integrity);
  check('after recovery: committed events survived the kill', db.sessions['life-1'] === 1 && db.sessions['life-2'] === 1, JSON.stringify(db.sessions));
  check('after recovery: WAL checkpointed', db.walBytes === 0, `wal=${db.walBytes} bytes`);
  // 6. --quit with nothing running exits and never starts the app
  const lone = start('--quit');
  const code = await within(lone.exitedP, 15_000);
  check('--quit with no instance: exits', code !== 'timeout', `exit=${code}`);
  check('--quit with no instance: API never came up', (await health(2000)) === null);
  check('--quit with no instance: no processes left', ours() === 0);
} catch (e) {
  check('unexpected error', false, String(e?.stack ?? e));
} finally {
  // on failure, stop only this run's isolated processes (matched by its temporary data dir)
  if (ours() > 0) execFileSync('powershell', ['-NoProfile', '-Command', `Get-CimInstance Win32_Process | Where-Object { $_.Name -eq '${exeName}' -and $_.CommandLine -like '*${home.replace(/'/g, "''")}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`]);
  const failed = results.filter((r) => !r.ok).length;
  console.log(JSON.stringify({ exe, home, passed: results.length - failed, failed }));
  if (!failed) { rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); rmSync(agentHome, { recursive: true, force: true }); }
  process.exitCode = failed ? 1 : 0;
}
