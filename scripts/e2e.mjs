// End-to-end: starts the packaged-mode app on a throwaway data dir, drives synthetic agent traffic through the real
// HTTP hook/OTLP/API endpoints, lets the app walk every page, then asserts on the renderer report and stored data.
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, existsSync, statSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const electron = createRequire(import.meta.url)('electron');
const home = mkdtempSync(join(tmpdir(), 'ct-e2e-home-'));
const shots = process.env.E2E_OUT ?? join(tmpdir(), `ct-e2e-shots-${Date.now()}`);
const apiPort = 30000 + Math.floor(Math.random() * 10000);
// A stuck app tells nothing on its own: say whether it is still running and, on macOS, where its main thread waits.
const stuck = (p) => (p.exitCode !== null || p.signalCode ? `app had exited (code ${p.exitCode}, signal ${p.signalCode})` : `app still running${process.platform === 'darwin' ? `; main-thread sample:\n${(spawnSync('sample', [String(p.pid), '3'], { encoding: 'utf8' }).stdout ?? '').split('\n').slice(0, 80).join('\n')}` : ''}`);
// Every listener on its own random port so several worktrees can run e2e at the same time.
writeFileSync(join(home, 'config.json'), JSON.stringify({ api: { port: apiPort }, monitoring: { otlp: { port: apiPort + 1 } }, egress: { port: apiPort + 2 }, ui: { minimize_to_tray: false } }));

const agentHome = mkdtempSync(join(tmpdir(), 'ct-e2e-agents-'));
// Regression guard: an e2e run must never touch the real user's agent configs.
const realConfigs = ['.claude/settings.json', '.cursor/hooks.json', '.codex/hooks.json', '.codex/config.toml', '.gemini/settings.json'].map((p) => join(homedir(), p));
const snapshot = () => realConfigs.map((f) => (existsSync(f) ? readFileSync(f, 'utf8') : null));
const before = snapshot();
const env = { ...process.env, CORTEXTRACE_HOME: home, CORTEXTRACE_AGENT_HOME: agentHome, CORTEXTRACE_E2E_DIR: shots, ...(process.env.E2E_APP ? { CORTEXTRACE_ALLOW_E2E_IN_PACKAGED: '1' } : {}) };
delete env.ELECTRON_RUN_AS_NODE;
// E2E_APP runs an installed/packaged binary instead of the source checkout.
// Headless Linux (xvfb) has no GPU; page capture fails with UnknownVizError unless GPU compositing is off.
// macOS: safeStorage asks the login keychain at start; on an unattended Mac its access dialog is never answered and the
// app waits forever (sampled: SecItemCopyMatching on the main thread). The run uses Chromium's mock keychain instead.
const gpuArgs = process.platform === 'linux' ? ['--disable-gpu'] : process.platform === 'darwin' ? ['--use-mock-keychain'] : [];
// Phase timestamps: tell slow app start, slow app run, slow process exit and slow post-checks apart.
// A freshly built bundle is scanned by on-access antivirus on its first open (measured: 2.4 s for dist on Windows Defender,
// against 0.6 s app start after it). Read it once here so that scan is not counted as app start-up.
if (!process.env.E2E_APP) { const t = Date.now(); for (const f of ['main.cjs', 'preload.cjs']) readFileSync(join(root, 'dist', f)); console.log(`[e2e] first read of dist: ${Date.now() - t} ms`); }
const T0 = Date.now(); const lap = (m) => console.log(`[e2e +${((Date.now() - T0) / 1000).toFixed(1)} s] ${m}`);
const app = process.env.E2E_APP ? spawn(process.env.E2E_APP, gpuArgs, { env, stdio: 'inherit' }) : spawn(electron, [root, ...gpuArgs], { env, stdio: 'inherit' });
const exited = new Promise((r) => app.on('exit', r));

// wait for API
const base = `http://127.0.0.1:${apiPort}`;
let apiUp = false;
for (let i = 0; i < 100 && !apiUp; i++) {
  try { apiUp = (await fetch(`${base}/v1/health`)).ok; } catch { /* not up yet */ }
  if (!apiUp) await new Promise((r) => setTimeout(r, 200));
}
// Say so plainly instead of failing later with a bare ECONNREFUSED from the synthetic load.
if (!apiUp) { const why = stuck(app); app.kill(); throw new Error(`local API not answering on ${base} after 20 s of app start: ${why}`); }
const { simulate, httpSink } = await import(pathToFileURL(join(root, 'src/synthetic/agent.ts')).href);
const tokens = JSON.parse(readFileSync(join(home, 'tokens.json'), 'utf8'));
const sent = await simulate(httpSink(base, `http://127.0.0.1:${apiPort + 1}`, tokens.ingest), { agents: 12, eventsPerMinute: 3000, suspiciousRatio: 0.05, durationSec: 6 });
console.log(`synthetic actions sent: ${sent}`);
lap('api up, synthetic load sent');
// M1: a v2 SDK event on /api/v2 (decision must be ignored), and a control route that must be refused over HTTP.
const v2 = await fetch(`${base}/api/v2/events`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.ingest}` }, body: JSON.stringify([{ event_version: 2, event_type: 'command_execution', agent_type: 'sdk-agent', session_id: 'e2e-v2', payload: { command: 'git status' }, decision: 'allow' }]) });
const control = await fetch(`${base}/api/v2/control/alerts/00000000-0000-4000-8000-000000000000/acknowledge`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.api}` }, body: '{}' });

const code = await Promise.race([exited, new Promise((r) => setTimeout(() => r('timeout'), 180_000).unref())]);
if (code === 'timeout') {
  if (process.platform === 'win32') {
    // Diagnostics: the app's whole process tree at the moment it failed to exit.
    const { execFileSync } = await import('node:child_process');
    const ps = `$all = Get-CimInstance Win32_Process; function T($p,$d){ $all | ? { $_.ParentProcessId -eq $p } | % { ('  ' * $d) + $_.ProcessId + ' ' + $_.Name + ' ' + ($_.CommandLine -replace '.*--type=([a-z-]+).*','type=$1').Substring(0,[Math]::Min(80,(($_.CommandLine -replace '.*--type=([a-z-]+).*','type=$1')).Length)); T $_.ProcessId ($d+1) } }; '${app.pid} main'; T ${app.pid} 1`;
    try { console.error(`process tree at timeout:\n${execFileSync('powershell.exe', ['-NoProfile', '-Command', ps], { encoding: 'utf8' })}`); } catch (e) { console.error('tree dump failed', e.message); }
  }
  app.kill();
  const log = existsSync(join(shots, 'progress.log')) ? readFileSync(join(shots, 'progress.log'), 'utf8').trim().split('\n').slice(-8).join('\n  ') : '(no progress log)';
  throw new Error(`app did not finish e2e run; last steps:\n  ${log}`);
}
lap('app process exited');
const report = JSON.parse(readFileSync(join(shots, 'report.json'), 'utf8'));
const failures = [];
// Regression: an uncaught main-process error (e.g. using the store after shutdown) must fail the run, not hide behind a dialog.
const progressLog = existsSync(join(shots, 'progress.log')) ? readFileSync(join(shots, 'progress.log'), 'utf8') : '';
for (const line of progressLog.split('\n').filter((l) => l.includes('UNCAUGHT'))) failures.push(`main process: ${line.slice(0, 400)}`);
if (report.errors.length) failures.push(`renderer errors:\n  ${report.errors.join('\n  ')}`);
for (const r of report.results) {
  if (!r.sidebar || !r.title) failures.push(`page ${r.page} did not render the dashboard shell`);
  if (r.text < 20) failures.push(`page ${r.page} rendered almost no content (${r.text} chars)`);
  if (r.ready === false) failures.push(`page ${r.page} never finished rendering (still loading or empty after ${r.ms} ms)`);
  for (const v of (r.a11y ?? []).filter((x) => x.impact === 'serious')) failures.push(`a11y ${r.page}: ${v.rule} ${v.target}: ${v.message}`);
}
if (!existsSync(join(shots, '99-session-detail.png'))) failures.push('session detail not captured');
if (!existsSync(join(shots, '00-window-minimized.png'))) failures.push('capture failed while the window was minimized (occlusion)');
{
  const after = snapshot();
  const changed = realConfigs.flatMap((f, i) => after[i] === before[i] ? [] : [`${f} (${before[i] == null ? 'appeared' : after[i] == null ? 'removed' : `changed, now modified ${statSync(f).mtime.toISOString()}`})`]);
  if (changed.length) failures.push(`e2e modified a real agent config under the user home directory: ${changed.join('; ')}`);
}
lap('report and agent-config checks done');
if (v2.status !== 200) failures.push(`v2 ingest returned ${v2.status}`);
if (control.status !== 403) failures.push(`control route over HTTP returned ${control.status}, expected 403`);
if (!report.results.some((r) => r.page === 'audit' && r.text >= 20)) failures.push('audit page did not render');
// M2a: all four modal buttons, in order: allow once, allow always, deny, deny and kill
const wantGate = [['allow_once', 'allow'], ['allow_always', 'allow'], ['deny', 'deny'], ['deny_kill', 'deny']];
for (const [verdict, decision] of wantGate) {
  const g = (report.gate ?? []).find((x) => x.verdict === verdict);
  if (!g || !g.modal || !g.focus || g.decision !== decision || g.decided_by !== 'user') failures.push(`gate modal ${verdict}: ${JSON.stringify(g)}`);
}
if (!report.bulk?.bar || !report.bulk.approved) failures.push('bulk approve of identical low-risk requests failed: ' + JSON.stringify(report.bulk));
if (!report.killed) failures.push('"Deny and kill session" did not kill the session');
if (!existsSync(join(shots, '98-gate-modal.png'))) failures.push('gate modal not captured');
{
  // After the app has exited: the stored v2 event, and the audit chain with its anchors outside the database.
  const { Store } = await import(pathToFileURL(join(root, 'src/storage/db.ts')).href);
  const { AuditLog } = await import(pathToFileURL(join(root, 'src/storage/audit.ts')).href);
  const store = new Store(join(home, 'cortextrace.db'));
  const ev = store.queryEvents({ session_id: 'e2e-v2' })[0];
  if (!ev || ev.event_version !== 2 || ev.decision !== 'none') failures.push(`v2 event not stored as expected: ${JSON.stringify(ev && { v: ev.event_version, d: ev.decision })}`);
  const audit = new AuditLog(store, join(home, 'audit-anchors.jsonl'));
  const v = audit.verify();
  if (!v.ok || v.checked < 1) failures.push(`audit chain: ok=${v.ok} entries=${v.checked} ${JSON.stringify(v.problems)}`);
  if (!existsSync(join(home, 'audit-anchors.jsonl'))) failures.push('audit-anchors.jsonl not written on shutdown');
  // Item 57: synthetic exfiltration -> detection -> incident -> every response action, each with its audit entry.
  const inc = report.incident ?? {};
  if (!inc.found) failures.push(`exfiltration scenario raised no incident: ${JSON.stringify(inc)}`);
  else {
    if (inc.detection_type !== 'exfil_correlation') failures.push(`exfiltration detection type: ${inc.detection_type}`);
    for (const k of ['kill', 'block', 'exception', 'replay']) if (!inc.present?.[k]) failures.push(`incident response action missing from the page: ${k}`);
    const na = inc.present?.unavailable ?? [];
    if (na.length !== 6 || na.some((x) => x.button || !/: .{10,}/.test(x.text))) failures.push(`actions this device cannot perform must be listed with a reason, never as buttons: ${JSON.stringify(na)}`);
    for (const k of ['replayOpen', 'blocked', 'excepted', 'status', 'killedUi', 'sessionKilled']) if (!inc[k]) failures.push(`incident response step failed: ${k}`);
    const want = [['egress.rule_added', (e) => e.target.includes(inc.host) && e.target.includes('deny'), 'e2e: exfiltration destination'], ['detection.marked_expected', (e) => e.target === inc.host, 'e2e: expected transfer'],
      ['alert.acknowledged', (e) => e.links?.incident_id === inc.incident_id, 'e2e: investigating the transfer'], ['session.killed', (e) => e.target === inc.session_id, 'e2e: stop the exfiltrating session']];
    for (const [action, match, reason] of want) {
      const hit = audit.list({ action, limit: 500 }).entries.find((e) => match(e));
      if (!hit) failures.push(`audit has no ${action} for the exfiltration incident`);
      else {
        if (hit.reason !== reason) failures.push(`audit ${action}: reason ${JSON.stringify(hit.reason)}, expected ${JSON.stringify(reason)}`);
        if (hit.actor?.type !== 'user') failures.push(`audit ${action}: actor ${JSON.stringify(hit.actor)} is not the signed-in user`);
      }
    }
  }
  console.log(`audit chain verified: ${v.checked} entries, ${audit.anchors().length} anchors`);
  store.close();
}
console.log(`screenshots: ${shots}`);
lap('store and audit-chain checks done');

// Item 52: visual regression. A second, data-free launch captures the key screens in light, dark and high contrast at a fixed size
// and scale; the PNGs are compared with tests/visual/desktop/<platform>/ (tolerance in scripts/visual.ts). A diff fails the run.
// A baseline is only written when missing and E2E_VISUAL_APPROVE_NEW=1; existing baselines are never overwritten.
{
  const { compareDirs, VISUAL_TOLERANCE } = await import(pathToFileURL(join(root, 'scripts/visual.ts')).href);
  const vHome = mkdtempSync(join(tmpdir(), 'ct-e2e-visual-home-'));
  const vOut = join(shots, 'visual-actual');
  const vPort = 30000 + Math.floor(Math.random() * 10000);
  // The collectors watch the real machine (processes, connections, files); with them off the store stays empty and the screens are deterministic.
  writeFileSync(join(vHome, 'config.json'), JSON.stringify({ api: { port: vPort }, monitoring: { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: false }, otlp: { enabled: false, port: vPort + 1 } }, egress: { port: vPort + 2 }, ui: { minimize_to_tray: false } }));
  // Agent discovery reads the real machine (home, LOCALAPPDATA, APPDATA); pointing them at an empty directory keeps the agent list empty.
  const vAgents = mkdtempSync(join(tmpdir(), 'ct-e2e-visual-agents-'));
  const vEnv = { ...env, CORTEXTRACE_HOME: vHome, CORTEXTRACE_AGENT_HOME: vAgents, HOME: vAgents, USERPROFILE: vAgents, APPDATA: join(vAgents, 'AppData', 'Roaming'), LOCALAPPDATA: join(vAgents, 'AppData', 'Local'), XDG_CONFIG_HOME: join(vAgents, '.config'), CORTEXTRACE_E2E_DIR: vOut, CORTEXTRACE_E2E_VISUAL: '1' };
  // CPU raster for captures on every OS: GPU antialiasing of curves differs between a real GPU and a CI software adapter
  const vArgs = ['--force-device-scale-factor=1', '--disable-gpu', ...gpuArgs.filter((a) => a !== '--disable-gpu')];
  const vApp = process.env.E2E_APP ? spawn(process.env.E2E_APP, vArgs, { env: vEnv, stdio: 'inherit' }) : spawn(electron, [root, ...vArgs], { env: vEnv, stdio: 'inherit' });
  const vExit = await Promise.race([new Promise((r) => vApp.on('exit', r)), new Promise((r) => setTimeout(() => r('timeout'), 180_000).unref())]);
  if (vExit === 'timeout') { const why = stuck(vApp); vApp.kill(); failures.push(`visual capture launch did not finish: ${why}`); }
  else {
    const vReport = existsSync(join(vOut, 'report.json')) ? JSON.parse(readFileSync(join(vOut, 'report.json'), 'utf8')) : null;
    if (!vReport) failures.push('visual capture wrote no report');
    else {
      for (const f of vReport.visual.failed) failures.push(`visual capture: ${f}`);
      for (const e of vReport.errors) failures.push(`visual capture renderer error: ${e}`);
    }
    const baselineDir = join(root, 'tests', 'visual', 'desktop', process.platform);
    // A platform whose baselines were never adopted (fonts differ per OS) is stated loudly, not silently skipped; adopt it by committing the
    // reviewed captures (the CI artifact's visual-actual folder) to that directory. Once the directory exists every screen is enforced.
    if (!existsSync(baselineDir) && process.env.E2E_VISUAL_APPROVE_NEW !== '1') console.warn(`visual regression NOT enforced on ${process.platform}: no baselines in ${baselineDir} (captures are in ${vOut}; see docs/V2_MANUAL_CHECKS.md)`);
    const r = existsSync(baselineDir) || process.env.E2E_VISUAL_APPROVE_NEW === '1'
      ? compareDirs({ baselineDir, actualDir: vOut, diffDir: join(shots, 'visual-diff'), approveNew: process.env.E2E_VISUAL_APPROVE_NEW === '1' })
      : { failures: [], compared: 0, written: [] };
    failures.push(...r.failures);
    console.log(`visual regression: ${r.compared} screenshots compared with the baselines (tolerance ${VISUAL_TOLERANCE.channel}/255 per channel, ${(VISUAL_TOLERANCE.ratio * 100).toFixed(2)} % of pixels), ${r.failures.length} failures${r.written.length ? `, ${r.written.length} new baselines written` : ''}`);
  }
}
lap('visual regression done');
if (failures.length) { console.error(failures.join('\n')); process.exit(1); }
const slow = [...report.results].sort((x, y) => (y.ms ?? 0) - (x.ms ?? 0)).slice(0, 5).map((r) => `${r.page} ${r.ms} ms`).join(", ");
console.log(`slowest pages to render: ${slow}`);
console.log(`e2e ok: ${report.results.length} pages rendered without renderer errors`);
