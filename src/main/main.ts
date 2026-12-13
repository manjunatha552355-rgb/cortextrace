import { monitorEventLoopDelay } from 'node:perf_hooks';
import { app, safeStorage, powerMonitor, BrowserWindow, Tray, Menu, Notification, ipcMain, dialog, shell, nativeImage, nativeTheme, session, type IpcMainInvokeEvent } from 'electron';
import { deployPackages } from '../integrations/mdm.ts';
import { enrolArgs } from './enrol-args.ts';
import { listWorkloads } from '../integrations/ci.ts';
import { join } from 'node:path';
import { writeFileSync, appendFileSync, readFileSync, statSync } from 'node:fs';
import { startRuntime, type Runtime } from '../runtime.ts';
import type { StreamBatch } from '../core/engine.ts';
import { RULES } from '../detection/rules.ts';
import { DEFAULT_POLICIES } from '../detection/policy.ts';
import { z } from 'zod';
import { userInfo } from 'node:os';
import { SEVERITIES, EVENT_TYPES, SOURCES, AUDIT_CATEGORIES, DATA_CLASSES } from '../core/schema.ts';
import type { ChangeContext } from '../core/config.ts';
import { CHANNELS, type Channel } from './channels.ts';
import { VERDICTS, type Approval } from '../gate/approvals.ts';
import { actionHash, actionRequestSchema } from '../gate/action.ts';
import { applyLoginItem } from './login-item.ts';
import { isTrustedRendererUrl } from './trust.ts';
import { keyIdOf } from '../core/signed-docs.ts';
import { CANARY_KINDS } from '../detection/canary.ts';
import { PROFILES } from '../sandbox/sandbox.ts';
import { shimCommand } from '../supply/mcp.ts';

// Dev server only for source runs: a packaged build ignores the variable, so it cannot widen IPC trust or the CSP.
const DEV_URL = app.isPackaged ? undefined : process.env.CORTEXTRACE_DEV_URL;
let rt: Runtime | null = null;
let win: BrowserWindow | null = null;
let tray: Tray | null = null;
let quitting = false;
/** Every live OS notification, so they can be closed before quitting (see will-quit below). */
const liveNotifications = new Set<Notification>();
function showNotification(opts: Electron.NotificationConstructorOptions, onClick: () => void) {
  if (!Notification.isSupported()) return;
  const n = new Notification(opts);
  n.on('click', onClick);
  n.on('close', () => liveNotifications.delete(n));
  n.on('failed', () => liveNotifications.delete(n));
  liveNotifications.add(n);
  n.show();
}

// A custom data dir (tests, e2e, side-by-side installs) gets its own Chromium profile and single-instance lock,
// so it never collides with the user's running monitor.
if (process.env.CORTEXTRACE_HOME) app.setPath('userData', join(process.env.CORTEXTRACE_HOME, 'electron'));

// Test-only e2e run; packaged builds require a second explicit opt-in so a stray env var cannot trigger screenshot capture.
const E2E = !!process.env.CORTEXTRACE_E2E_DIR && (!app.isPackaged || process.env.CORTEXTRACE_ALLOW_E2E_IN_PACKAGED === '1');
// Windows native occlusion tracking marks a window that is covered, or on a locked or idle screen, as hidden: Chromium then
// stops producing frames, capturePage fails with UnknownVizError and the page reports visibilityState "hidden" while the
// window is visible and not minimized (M4-console-final gate, run 4). The e2e run captures and drives the page from the main
// process and must not depend on what is on top of the screen, so occlusion tracking is off for e2e runs only.
if (E2E) app.commandLine.appendSwitch('disable-features', 'CalculateNativeWinOcclusion');

// `Cortextrace --quit` asks the running instance to quit cleanly (scripts, installers): closing the window only hides it
// to the tray. With no instance running, --quit exits without starting one.
const QUIT_ARG = '--quit';
if (!app.requestSingleInstanceLock() || process.argv.includes(QUIT_ARG)) {
  app.quit();
} else {
  app.on('second-instance', (_e, argv, cwd) => {
    if (argv.includes(QUIT_ARG)) return app.quit();
    // started again at login (a managed installation starts it for everyone): already running, nothing to show
    if (argv.includes('--hidden')) return;
    showWindow();
    void enrolFromArgs(argv, cwd);
  });
  app.whenReady().then(boot).catch((e) => {
    dialog.showErrorBox('Cortextrace failed to start', String(e?.stack ?? e));
    app.exit(1);
  });
}

/** Seals connector credentials and the CA key with the OS keychain; Linux `basic_text` is not a keychain, so the ACL'd 0600 file is used with a visible warning. */
function makeSealer() {
  try {
    if (!safeStorage.isEncryptionAvailable()) return { sealer: null, warning: 'The OS keychain is unavailable: secrets are kept in a user-only file.' };
    const backend = process.platform === 'linux' ? safeStorage.getSelectedStorageBackend() : 'os';
    if (backend === 'basic_text' || backend === 'unknown') return { sealer: null, warning: 'No desktop keyring was found (basic_text backend): secrets are kept in a user-only file instead of the keychain.' };
    return {
      sealer: { backend, seal: (b: Buffer) => safeStorage.encryptString(b.toString('base64')), unseal: (b: Buffer) => Buffer.from(safeStorage.decryptString(b), 'base64') },
      warning: null,
    };
  } catch { return { sealer: null, warning: 'The OS keychain could not be used: secrets are kept in a user-only file.' }; }
}

async function boot() {
  const dataDir = process.env.CORTEXTRACE_HOME ?? app.getPath('userData');
  const { sealer, warning: sealWarning } = makeSealer();
  rt = await startRuntime({
    dataDir, sealer, sealWarning,
    // Source builds run the shim from src/cli.ts; packaged builds ship no CLI, so config rewriting reports unavailable.
    shim: shimCommand(process.env, app.isPackaged ? null : join(app.getAppPath(), 'src', 'cli.ts')),
    // Tests and e2e point agent config discovery and hook installs at a throwaway home, never the real one.
    // OS keystore (DPAPI, Keychain, libsecret) protects the governance signing and backup keys when available
    governance: { keyProtector: safeStorage.isEncryptionAvailable() ? { name: 'electron_safeStorage', encrypt: (b) => safeStorage.encryptString(b.toString('base64')), decrypt: (b) => Buffer.from(safeStorage.decryptString(b), 'base64') } : null },
    ...(process.env.CORTEXTRACE_AGENT_HOME ? { home: process.env.CORTEXTRACE_AGENT_HOME } : {}),
    notify: (a, d) => {
      showNotification({ title: `${a.severity}: ${a.title}`, body: `${d.agent_type} — ${d.reason}`.slice(0, 240), urgency: a.severity === 'CRITICAL' ? 'critical' : 'normal' },
        () => { showWindow(); win?.webContents.send('navigate', { page: 'threats', alert_id: a.alert_id }); });
    },
  });

  // Deny every permission request (camera, geolocation, notifications from web content, etc.).
  session.defaultSession.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
  session.defaultSession.setPermissionCheckHandler(() => false);
  // No webviews, no new windows and no navigation away from the app, for every web contents (item 34).
  app.on('web-contents-created', (_e, wc) => {
    wc.on('will-attach-webview', (ev) => ev.preventDefault());
    wc.setWindowOpenHandler(({ url }) => {
      if (url.startsWith('https://')) void shell.openExternal(url);
      return { action: 'deny' };
    });
    wc.on('will-navigate', (ev, url) => { if (!isTrustedUrl(url)) ev.preventDefault(); });
  });
  session.defaultSession.webRequest.onHeadersReceived((details, cb) => {
    cb({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [DEV_URL
          ? "default-src 'self' 'unsafe-inline' http://localhost:* ws://localhost:*; img-src 'self' data:"
          : "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"],
      },
    });
  });

  registerIpc();
  attachGateUi();
  createTray();
  applyLoginItem(app, rt.engine.cfg().ui.start_on_login);
  rt.engine.config.onChange(() => { applyLoginItem(app, rt!.engine.cfg().ui.start_on_login); updateTray(); });

  // Coalesce stream batches so a burst of telemetry cannot flood the renderer.
  let pending: StreamBatch = { events: [], detections: [], alerts: [] };
  let timer: NodeJS.Timeout | null = null;
  rt.engine.on('batch', (b: StreamBatch) => {
    pending.events.push(...b.events.slice(-500));
    if (pending.events.length > 1000) pending.events = pending.events.slice(-1000);
    pending.detections.push(...b.detections);
    pending.alerts.push(...b.alerts);
    if (rt!.engine.stopped) return;
    timer ??= setTimeout(() => {
      timer = null;
      if (!rt || rt.engine.stopped) return;
      if (win && !win.isDestroyed() && win.isVisible()) win.webContents.send('stream', pending);
      pending = { events: [], detections: [], alerts: [] };
      updateTray();
    }, 500);
  });

  // a large evidence pack is built in the background: tell the person when it is ready (item 29)
  rt.engine.on('compliance.pack', (m: { pack_id: string; status: string }) => {
    if (m.status === 'ready') showNotification({ title: 'Evidence pack ready', body: 'Your compliance evidence pack finished generating.', silent: true }, () => { showWindow(); win?.webContents.send('navigate', { page: 'compliance' }); });
  });

  const startHidden = process.argv.includes('--hidden');
  if (!startHidden) createWindow();
  for (const err of rt.errors) rt.engine.log.warn('startup', err);
  void enrolFromArgs(process.argv, process.cwd());
}

/**
 * Item 17: joins a fleet from the command the console shows. Any program of this user can start the app with arguments, and the
 * fleet decides what agents may do here, so a person confirms it. Device management uses managed.json instead (item 49).
 */
async function enrolFromArgs(argv: string[], cwd: string) {
  try {
    const req = enrolArgs(argv, cwd);
    if (!req || !rt) return;
    const host = new URL(req.server_url).host;
    const { response } = await dialog.showMessageBox({
      type: 'question', title: 'Cortextrace', buttons: ['Connect', 'Cancel'], defaultId: 1, cancelId: 1, noLink: true,
      message: `Connect this computer to ${host}?`,
      detail: 'Your organisation will see what AI agents do on this computer. It can set the rules agents must follow and stop them. Connect only if your organisation gave you this command.',
    });
    if (response !== 0) return;
    await rt.engine.enrol(req, asUser('joined from the install command'));
    await dialog.showMessageBox({ type: 'info', title: 'Cortextrace', message: `Connected to ${host}`, detail: 'This computer now follows the rules of your organisation.' });
  } catch (e) { dialog.showErrorBox('Cortextrace could not connect to the fleet server', (e as Error).message); }
}

function createWindow() {
  win = new BrowserWindow({
    width: 1440, height: 900, minWidth: 1024, minHeight: 640,
    title: 'Cortextrace',
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#111110' : '#f7f7f5',
    titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : 'default',
    autoHideMenuBar: true,
    // visual capture needs exactly 1280x800 even on a smaller screen (macOS clamps windows to the screen otherwise)
    enableLargerThanScreen: !!process.env.CORTEXTRACE_E2E_VISUAL,
    show: false,
    webPreferences: {
      preload: join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      spellcheck: false,
    },
  });
  win.once('ready-to-show', () => win?.show());
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//.test(url)) void shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => { if (!isTrustedUrl(url)) e.preventDefault(); });
  win.on('close', (e) => {
    if (!quitting && rt?.engine.cfg().ui.minimize_to_tray) {
      e.preventDefault();
      win?.hide();
    }
  });
  win.on('closed', () => { win = null; });
  if (E2E) runE2E(win, process.env.CORTEXTRACE_E2E_DIR!).catch((e) => { console.error('e2e run failed:', e); app.exit(1); });
  if (DEV_URL) void win.loadURL(DEV_URL);
  else void win.loadFile(join(__dirname, 'renderer', 'index.html'));
}

// Test-only: visits every page, screenshots it and records renderer errors, then exits. Enabled solely by env var.
async function runE2E(w: BrowserWindow, outDir: string) {
  const { mkdirSync, appendFileSync } = await import('node:fs');
  mkdirSync(outDir, { recursive: true });
  // Step log for diagnosing a run that never finishes (scripts/e2e.mjs prints its tail on timeout).
  const progress = (m: string) => { try { appendFileSync(join(outDir, 'progress.log'), `${new Date().toISOString()} ${m}\n`); } catch { /* diagnostics only */ } };
  progress('runE2E start');
  // An uncaught main-process error would otherwise open a modal dialog that nobody clicks; record it and fail the run.
  process.on('uncaughtException', (err) => progress(`UNCAUGHT ${err?.stack ?? err}`));
  process.on('unhandledRejection', (err) => progress(`UNCAUGHT (rejection) ${(err as Error)?.stack ?? err}`));
  const errors: string[] = [];
  w.webContents.on('console-message', (e) => { if (e.level === 'error') errors.push(e.message); });
  w.webContents.on('render-process-gone', (_e, d) => errors.push(`renderer gone: ${d.reason}`));
  w.webContents.on('unresponsive', () => progress('renderer unresponsive'));
  w.webContents.on('responsive', () => progress('renderer responsive again'));
  await new Promise<void>((r) => w.webContents.once('did-finish-load', () => r()));
  progress('window loaded');
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
  // Window and session state, logged when a page is slow or a capture fails: names occlusion, a hidden page or a locked screen.
  const env = async () => {
    let vis = '?'; try { vis = String(await Promise.race([w.webContents.executeJavaScript('document.visibilityState'), wait(2000).then(() => 'no-answer')])); } catch { vis = 'error'; }
    app.getAppMetrics(); await wait(1000);
    const m = app.getAppMetrics(); const rpid = w.webContents.getOSProcessId();
    const cpu = (pred: (x: Electron.ProcessMetric) => boolean) => m.filter(pred).map((x) => Math.round(x.cpu.percentCPUUsage)).join('/') || '?';
    return `visible=${w.isVisible()} minimized=${w.isMinimized()} focused=${w.isFocused()} page=${vis} idle=${powerMonitor.getSystemIdleState(60)} cpu% renderer=${cpu((x) => x.pid === rpid)} gpu=${cpu((x) => x.type === 'GPU')} main=${cpu((x) => x.type === 'Browser')}`;
  };
  // Every renderer call here is bounded: a call that never answers fails the run at once, naming the step and the window state.
  // Where a hung renderer is stuck: pause it through the DevTools debugger and log the top call frames.
  const dbg = w.webContents.debugger;
  const rendererStack = async (): Promise<string> => {
    try { if (!dbg.isAttached()) dbg.attach('1.3'); const en = await Promise.race([dbg.sendCommand('Debugger.enable').then(() => 'ok'), wait(5000).then(() => 'timeout')]); if (en !== 'ok') return 'Debugger.enable did not answer (renderer main thread blocked)'; } catch (e) { return `debugger unavailable: ${(e as Error).message}`; }
    const got = new Promise<string>((res) => {
      const on = (_e: unknown, method: string, params: { callFrames: { functionName: string; url: string; location: { lineNumber: number; columnNumber: number } }[] }) => {
        if (method !== 'Debugger.paused') return;
        dbg.off('message', on);
        res(params.callFrames.slice(0, 15).map((f) => `${f.functionName || '(anon)'}@${f.url.split('/').pop()}:${f.location.lineNumber + 1}:${f.location.columnNumber + 1}`).join(' <- '));
      };
      dbg.on('message', on);
    });
    try { await Promise.race([dbg.sendCommand('Debugger.pause'), wait(5000)]); } catch (e) { return `pause failed: ${(e as Error).message}`; }
    const s = await Promise.race([got, wait(5000).then(() => 'no pause within 5 s')]);
    void dbg.sendCommand('Debugger.resume').catch(() => undefined);
    return s;
  };
  const ejs = async (js: string, step: string) => Promise.race([w.webContents.executeJavaScript(js), wait(10_000).then(async () => { const m = `renderer did not answer within 10 s at step "${step}" ${await env()}`; progress(m); progress(`renderer stack: ${await rendererStack()}`); throw new Error(m); })]);
  // Screenshot capture only: Chromium's compositor occasionally fails with UnknownVizError (locked screen, GPU hiccup),
  // or never settles. Each attempt is capped at 15 s; up to 2 retries, each logged. Assertions are never retried.
  // capturePage is answered by the next drawn frame, so a repaint is requested until the capture settles. That alone did not
  // clear a rare macOS hang of the minimized window (renderer and GPU at 0 %, every attempt timed out); cause not proven.
  const shot = async (name: string) => {
    for (let attempt = 0; ; attempt++) {
      const repaint = setInterval(() => w.webContents.invalidate(), 100);
      try {
        const img = await Promise.race([w.webContents.capturePage(), wait(15_000).then(() => { throw new Error('UnknownVizError: capturePage did not settle within 15 s'); })]);
        writeFileSync(join(outDir, `${name.replace(/[^A-Za-z0-9_-]/g, '_')}.png`), (img as Electron.NativeImage).toPNG());
        return;
      } catch (e) {
        if (attempt >= 2 || !/UnknownVizError/.test(String((e as Error)?.message ?? e))) throw e;
        console.warn(`e2e: screenshot ${name} failed (${String((e as Error)?.message ?? e).slice(0, 80)}), retry ${attempt + 1} of 2`);
        progress(`screenshot ${name} retry ${attempt + 1} ${await env()}`);
        await wait(500);
      } finally { clearInterval(repaint); }
    }
  };
  // Visual regression capture (item 52): a second, data-free launch (scripts/e2e.mjs sets CORTEXTRACE_E2E_VISUAL) captures the key
  // screens in light, dark and high contrast at a fixed content size. The empty store makes every screen deterministic; scripts/visual.ts
  // compares the PNGs with the committed baselines after the app exits. Every wait is a condition (page ready, fonts loaded, frames painted).
  if (process.env.CORTEXTRACE_E2E_VISUAL) {
    const ejsv = (js: string) => ejs(js, 'visual capture');
    const pages = (process.env.CORTEXTRACE_E2E_VISUAL_PAGES ?? 'home,live,threats,sessions,agents,policies,approvals,audit,settings,help').split(',');
    const ready = '(() => { const m = document.querySelector("main.content"); return !!m && !m.__e2eSeen && !m.querySelector("[aria-busy=true]") && m.innerText.length >= 20; })()';
    // the window must be showing and the page must have painted: capturing a hidden or not yet painted window returns a blank frame.
    // Polled, never awaited inside the page: a window that is not drawing never runs requestAnimationFrame and an awaited promise would hang the run.
    const frames = '(() => { window.__frames = 0; const tick = () => { window.__frames++; requestAnimationFrame(tick); }; requestAnimationFrame(tick); })()';
    const painted = 'window.__frames >= 2 && document.fonts.status === "loaded" && document.visibilityState === "visible" && performance.getEntriesByName("first-contentful-paint").length > 0';
    const until = async (js: string, max = 20_000) => { for (const t0 = Date.now(); Date.now() - t0 < max; await wait(100)) if (await ejsv(js)) return true; return false; };
    const failed: string[] = [];
    w.setContentSize(1280, 800);
    w.show();
    for (const t0 = Date.now(); !w.isVisible() && Date.now() - t0 < 20_000; await wait(100));
    // Dates on screen (chart axes, "last 30 days") must not change with the day the run happens: the page clock is fixed before any page script runs.
    w.webContents.debugger.attach('1.3');
    await w.webContents.debugger.sendCommand('Page.enable');
    await w.webContents.debugger.sendCommand('Page.addScriptToEvaluateOnNewDocument', { source: '(() => { const FIXED = Date.UTC(2026, 0, 15, 12, 0, 0); const D = Date; window.Date = class extends D { constructor(...a) { if (a.length) super(...a); else super(FIXED); } static now() { return FIXED; } }; })();' });
    for (const theme of ['light', 'dark', 'high-contrast'] as const) {
      rt!.engine.config.update({ ui: { onboarded: true, theme } });
      w.webContents.reload();
      await new Promise<void>((r) => w.webContents.once('did-finish-load', () => r()));
      progress(`visual ${theme}: page clock ${await ejsv('new Date().toISOString()')}`);
      await w.webContents.insertCSS('*, *::before, *::after { animation: none !important; transition: none !important; caret-color: transparent !important; scroll-behavior: auto !important; pointer-events: none !important; }'); // no :hover from the real mouse resting over the window
      // Mask, not a skipped screen: [data-volatile] marks the one kind of text that is the wall-clock time the engine wrote a row (audit entry times).
      // The fixed page clock cannot change a stored timestamp, so that text is hidden (layout kept) and everything else on the screen is still compared.
      // The hidden text still sized its auto-width table column, so a wider time ("10:12:55" vs "9:41:11") moved every column after
      // it by a pixel (gate M10-wsf run 9). A fixed width, wider than any formatted time, keeps the layout independent of the clock.
      await w.webContents.insertCSS('[data-volatile] { visibility: hidden !important; width: 220px !important; min-width: 220px !important; white-space: nowrap !important; }');
      for (const p of pages) {
        // a page that is already on screen keeps its <main>: only a different page must remount before it counts as rendered
        const here = String(await ejsv('location.hash')).replace(/^#\/?/, '');
        if ((here || 'home') !== p) await ejsv('{ const m = document.querySelector("main.content"); if (m) m.__e2eSeen = true; }');
        await ejsv(`location.hash = '#/${p}'`);
        if (!(await until(ready))) failed.push(`${theme} ${p}: never finished rendering`);
        await ejsv(frames);
        for (const t0 = Date.now(); Date.now() - t0 < 20_000 && !(await ejsv(painted)); await wait(100));
        // a frame is only taken once two captures in a row are identical: the compositor can still present the previous page for a moment after the DOM changed
        let stable = false;
        for (let i = 0; i < 10 && !stable; i++) {
          const one = (await w.webContents.capturePage()).toBitmap(), two = (await w.webContents.capturePage()).toBitmap();
          stable = one.equals(two);
          if (!stable) await wait(150);
        }
        if (!stable) failed.push(`${theme} ${p}: the frame never became stable`);
        await shot(`${theme}-${p}`);
        progress(`visual ${theme} ${p}`);
      }
    }
    writeFileSync(join(outDir, 'report.json'), JSON.stringify({ errors, results: [], visual: { pages, failed } }, null, 2));
    quitting = true;
    app.quit();
    return;
  }
  // Regression (M3 gate, run 12): capture must work while the window is covered or minimized, as when the owner keeps
  // working during an e2e streak. Chromium stops painting occluded/minimized windows unless e2e mode turns that off.
  await wait(1000);
  // the window is minimized only after it has been shown and drawn once, as a person would: page load alone does not mean
  // either, and the first frame took up to 5 s on a cold macOS runner
  for (const t0 = Date.now(); !w.isVisible() && Date.now() - t0 < 20_000; await wait(100));
  await shot('00-window-before-minimize');
  progress(`before minimize ${await env()}`);
  w.minimize();
  await wait(1500);
  // twice: the second capture starts on a page that has already settled, the case that needs the repaint
  for (let i = 1; i <= 2; i++) { const t0 = Date.now(); await shot('00-window-minimized'); progress(`minimized capture ${i} ok ${Date.now() - t0} ms`); }
  w.restore();
  const pages = (process.env.CORTEXTRACE_E2E_PAGES ?? 'home,overview,live,threats,timeline,agents,sessions,graph,processes,commands,files,tools,network,mcp,policies,analytics,health,audit,approvals,decisions,gate-policies,network-control,reports,help,mcp-tools,packages,classification,ai-providers,threat-intel,secrets,settings,consent,escalations,endpoint,settings?tab=privacy,settings?tab=backups,posture,rules,identity,ai-inventory,notifications,siem,connectors,canaries,sandbox,usage,behaviour,browser,updates,compliance,marketplace').split(',');
  await wait(2500);
  await shot('00-onboarding');
  progress('onboarding captured');
  // CORTEXTRACE_E2E_THEME=dark|high-contrast re-runs the a11y checks (contrast) in another theme
  rt!.engine.config.update({ ui: { onboarded: true, ...(process.env.CORTEXTRACE_E2E_THEME ? { theme: process.env.CORTEXTRACE_E2E_THEME as 'dark' } : {}) } });
  // CORTEXTRACE_E2E_SIZE=1024x640 re-runs the page checks (text fit, target size) at another window size, e.g. the minimum
  const size = /^(\d+)x(\d+)$/.exec(process.env.CORTEXTRACE_E2E_SIZE ?? '');
  if (size) w.setContentSize(Number(size[1]), Number(size[2]));
  w.webContents.reload();
  await new Promise<void>((r) => w.webContents.once('did-finish-load', () => r()));
  await wait(1500);
  const results: { page: string; text: number; title: string; sidebar: boolean; ready: boolean; ms: number; a11y: { rule: string; impact: string; target: string; message: string }[] }[] = [];
  // A page is rendered when its <main> is a fresh element (main is keyed by page, so a new page remounts it), has content,
  // and holds no loading marker (aria-busy="true", used by every loading and skeleton state). No fixed sleep: a slow page is
  // measured (ms) and reported, never captured half-drawn. PAGE_READY_MAX_MS only bounds a page that never finishes.
  const PAGE_READY_MAX_MS = 20_000;
  const probeJs = '(() => { const m = document.querySelector("main.content"); return { fresh: !!m && !m.__e2eSeen, busy: !!m?.querySelector("[aria-busy=true]"), text: m?.innerText.length ?? 0, title: document.querySelector(".topbar h1")?.innerText ?? "", sidebar: !!document.querySelector("nav.sidebar") }; })()';
  // Start from the first listed page, whatever the app's default route is, so the loop below never waits for a remount
  // that cannot happen (navigating to the page already on screen keeps the same <main>).
  await w.webContents.executeJavaScript(`location.hash = '#/${pages[0]}'`);
  for (const t0 = Date.now(); Date.now() - t0 < PAGE_READY_MAX_MS; await wait(100)) { const pr = await w.webContents.executeJavaScript(probeJs); if (!pr.busy && pr.text >= 20) break; }
  let prevPage = pages[0]!.split('?')[0]!;
  progress(`first page ready ${await env()}`);
  // main-process event-loop delay per page: tells a blocked main process apart from a starved renderer
  const loop = monitorEventLoopDelay({ resolution: 20 }); loop.enable();
  for (const [i, p] of pages.entries()) {
    const samePage = p.split('?')[0] === prevPage; // a tab switch keeps the same <main>
    prevPage = p.split('?')[0]!;
    await w.webContents.executeJavaScript('{ const m = document.querySelector("main.content"); if (m) m.__e2eSeen = true; }');
    const t0 = Date.now();
    await w.webContents.executeJavaScript(`location.hash = '#/${p}'`);
    let probe = { fresh: false, busy: true, text: 0, title: '', sidebar: false };
    let ready = false;
    while (!ready && Date.now() - t0 < PAGE_READY_MAX_MS) {
      await wait(100);
      probe = await w.webContents.executeJavaScript(probeJs);
      ready = (probe.fresh || (samePage && Date.now() - t0 >= 300)) && !probe.busy && probe.text >= 20;
    }
    const ms = Date.now() - t0;
    await wait(150); // let the frame paint before the screenshot
    // item 59: the renderer's WCAG checks run on every page; serious violations fail the run
    const a11y = await w.webContents.executeJavaScript('window.__cortexA11y ? window.__cortexA11y() : []');
    results.push({ page: p, text: probe.text, title: probe.title, sidebar: probe.sidebar, ready, ms, a11y });
    await shot(`${String(i + 1).padStart(2, '0')}-${p}`);
    progress(`page ${p} ${ms} ms ready=${ready} main-loop-max=${Math.round(loop.max / 1e6)} ms${ms > 2000 || !ready ? ` ${await env()}` : ''}`); loop.reset();
  }
  // item 57: the incident page for the first real incident, in the same checks
  const firstAlert = rt!.engine.store.listAlerts({ limit: 1 })[0];
  if (firstAlert) {
    await w.webContents.executeJavaScript(`location.hash = '#/incident?id=${encodeURIComponent(firstAlert.incident_id)}'`);
    await wait(2500);
    const probe = await w.webContents.executeJavaScript('({ text: document.querySelector("main.content")?.innerText.length ?? 0, title: document.querySelector(".topbar h1")?.innerText ?? "", sidebar: !!document.querySelector("nav.sidebar") })');
    const a11y = await w.webContents.executeJavaScript('window.__cortexA11y ? window.__cortexA11y() : []');
    results.push({ page: 'incident', ...probe, a11y });
    await shot('97-incident');
  }
  const firstSession = rt!.engine.store.listSessions({ limit: 1 })[0];
  if (firstSession) {
    await w.webContents.executeJavaScript(`location.hash = '#/sessions?id=${encodeURIComponent(firstSession.session_id)}'`);
    await wait(3000);
    await shot('99-session-detail');
  }
  // M2a acceptance: drive the held-action modal through all four buttons in the real renderer.
  const engine = rt!.engine;
  engine.config.update({ gate: { mode: 'enforce' } });
  for (const sid of ['e2e-gate', 'e2e-kill']) engine.store.touchSession({ session_id: sid, agent_id: 'sdk-agent@e2e', agent_type: 'sdk-agent', process_id: null, workspace: null, user: null, started_at: Date.now(), last_activity: Date.now() }, 1);
  progress('session detail captured');
  await ejs(`location.hash = '#/approvals'`, 'open approvals');
  await wait(800);
  // Bulk approval (items 3, 56): two identical LOW access requests, selected with the keyboard (x, j, x), approved from the bulk bar.
  const bulkReq = { kind: 'network' as const, target: 'https://e2e-bulk.example/x', agent_type: 'sdk-agent', session_id: 'e2e-gate' };
  const bulkIds = [engine.gate.requestAccess(actionRequestSchema.parse(bulkReq), 'e2e').approval_id, engine.gate.requestAccess(actionRequestSchema.parse(bulkReq), 'e2e').approval_id];
  // Wait for conditions, never fixed sleeps: both request cards rendered (the inbox polls every 3 s), then each key
  // only after the previous one took effect, then the bulk bar enabled. A step that never happens fails the run.
  const until = async (js: string, step: string, max = 15_000) => { for (const t0 = Date.now(); Date.now() - t0 < max; await wait(100)) if (await ejs(js, step)) return true; progress(`bulk: "${step}" not met within ${max} ms`); return false; };
  const checkedCount = `document.querySelectorAll('.inbox-check:checked').length`;
  const focused = `(Array.prototype.indexOf.call(document.querySelectorAll('.inbox-card'), document.querySelector('.inbox-card[aria-current=true]')))`;
  progress('bulk: requests queued');
  await until(`document.querySelectorAll('.inbox-check[aria-label*="e2e-bulk.example"]').length >= 2`, 'cards rendered');
  for (const key of ['x', 'j', 'x']) {
    const before = Number(await ejs(checkedCount, `count before ${key}`));
    const focusedBefore = Number(await ejs(focused, `focus before ${key}`));
    await ejs(`window.dispatchEvent(new KeyboardEvent('keydown', { key: '${key}', bubbles: true }))`, `key ${key}`);
    // x checks the focused card (count goes up); j moves the focus to the next card
    await until(key === 'x' ? `${checkedCount} > ${before}` : `${focused} !== ${focusedBefore}`, `effect of ${key}`, 5000);
  }
  await until(`!!document.querySelector('[data-testid=inbox-bulk-approve]') && !document.querySelector('[data-testid=inbox-bulk-approve]').disabled`, 'bulk button enabled', 5000);
  const bulkBar = await ejs(`!!document.querySelector('[data-testid=inbox-bulk-bar]') && !document.querySelector('[data-testid=inbox-bulk-approve]').disabled`, 'bulk bar check');
  if (bulkBar) await ejs(`document.querySelector('[data-testid=inbox-bulk-approve]').click()`, 'bulk approve click');
  for (let i = 0; i < 30 && bulkBar && !bulkIds.every((id) => engine.gate.approvals.get(id)?.status === 'approved'); i++) await wait(100);
  const bulk = { bar: bulkBar, approved: bulkIds.every((id) => engine.gate.approvals.get(id)?.status === 'approved') };
  progress(`bulk approve: ${JSON.stringify(bulk)}`);
  const gate: { verdict: string; decision: string; decided_by: string; modal: boolean; focus: boolean }[] = [];
  const typeReason = `(() => { const t = document.querySelector('[data-testid=gate-modal] [data-testid=gate-reason]'); if (!t) return false; Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(t, 'e2e reason'); t.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`;
  for (const [verdict, testid] of [['allow_once', 'gate-allow-once'], ['allow_always', 'gate-allow-always'], ['deny', 'gate-deny'], ['deny_kill', 'gate-deny-kill']] as const) {
    const held = engine.decideAction({ kind: 'command', target: `git push --force origin e2e-${verdict}`, agent_type: 'sdk-agent', session_id: verdict === 'deny_kill' ? 'e2e-kill' : 'e2e-gate' });
    let modal = false, focus = false;
    // wait for the modal showing THIS action (every modal has the same buttons; the previous one may still be on screen)
    for (let i = 0; i < 40 && !modal; i++) { await wait(100); modal = await w.webContents.executeJavaScript(`(document.querySelector('[data-testid=gate-modal] [data-testid=gate-target]')?.textContent ?? '').endsWith('e2e-${verdict}') && !!document.querySelector('[data-testid=gate-modal] [data-testid=${testid}]')`); }
    if (modal) {
      // capture the settled dialog, not its 140 ms entry fade
      if (verdict === 'allow_once') { await w.webContents.executeJavaScript("Promise.all(document.querySelector('[data-testid=gate-modal]').getAnimations({ subtree: true }).map((a) => a.finished)).then(() => true)"); await shot('98-gate-modal'); }
      focus = await w.webContents.executeJavaScript(`document.querySelector('[data-testid=gate-modal]').contains(document.activeElement)`); // keyboard users land in the dialog
      await w.webContents.executeJavaScript(typeReason);
      await wait(100);
      await w.webContents.executeJavaScript(`document.querySelector('[data-testid=gate-modal] [data-testid=${testid}]').click()`);
    }
    const r = await Promise.race([held, wait(10_000).then(() => ({ decision: 'timeout', decided_by: 'e2e' }))]) as { decision: string; decided_by: string };
    gate.push({ verdict, decision: r.decision, decided_by: r.decided_by, modal, focus });
    progress(`gate ${verdict}: modal=${modal} decision=${r.decision}`);
  }
  const ejsq = (js: string) => ejs(js, 'incident response');
  // Item 57 acceptance: a synthetic exfiltration (credential file read, then an outbound transfer to a new destination) raises
  // the correlation detection and an incident; every response action the desktop offers is then driven in the real renderer.
  // Each step waits for a condition. The server-side assertions (audit entries) are made by scripts/e2e.mjs after exit.
  const incident: Record<string, unknown> = { found: false };
  {
    const sid = 'e2e-exfil', host = 'collect.exfil-e2e.example';
    engine.config.update({ egress: { correlation_learn_days: 0 } });
    engine.store.touchSession({ session_id: sid, agent_id: 'sdk-agent@e2e-exfil', agent_type: 'sdk-agent', process_id: null, workspace: null, user: null, started_at: Date.now(), last_activity: Date.now() }, 1);
    engine.hub.touch(sid, 'sdk-agent', null, { source: 'secret_path', what: '.env', event_id: null, key_types: [] });
    engine.hub.egress({ session_id: sid, agent_type: 'sdk-agent', host, port: 443, bytes: 4096, method: 'POST', via: 'proxy' }, true);
    await engine.flush();
    const alert = engine.store.listAlerts({ limit: 500 }).find((a) => a.session_id === sid);
    const det = engine.store.queryEvents({ session_id: sid, types: ['security_detection'] as never })[0];
    Object.assign(incident, { found: !!alert, session_id: sid, host, detection_type: (det?.payload as { detection_type?: string } | undefined)?.detection_type ?? null, incident_id: alert?.incident_id ?? null });
    if (alert) {
      await ejsq(`location.hash = '#/incident?id=${encodeURIComponent(alert.incident_id)}'`);
      const tid = (id: string) => `document.querySelector('[data-testid=${id}]')`;
      const onPage = await until(`!!${tid('incident-kill')} && !!${tid('incident-block-destination')}`, 'incident response panel');
      progress(`incident page for ${alert.incident_id}: ${onPage ? 'response panel rendered' : `not rendered (hash ${await ejsq('location.hash')}, main: ${String(await ejsq('document.querySelector("main.content")?.innerText.slice(0, 160)'))})`}`);
      const present = await ejsq(`({ kill: !!${tid('incident-kill')}, block: !!${tid('incident-block-destination')}, exception: !!${tid('incident-create-exception')}, replay: !!${tid('incident-open-replay')},
        unavailable: [...document.querySelectorAll('[data-testid=incident-unavailable] li')].map((li) => ({ text: li.textContent, button: !!li.querySelector('button') })) })`);
      Object.assign(incident, { present });
      progress(`incident present: ${JSON.stringify(present)}`);
      await shot('96-incident-response');
      const click = (id: string) => ejsq(`!!${tid(id)} && (${tid(id)}.click(), true)`);
      const confirmWith = async (reasonText: string, typed?: string) => {
        if (!(await until(`!!document.querySelector('dialog[open] [data-testid=confirm-reason]')`, 'incident step', 5000))) return false;
        const setVal = (testid: string, proto: string, v: string) => `(() => { const el = document.querySelector('dialog[open] [data-testid=${testid}]'); if (!el) return false; Object.getOwnPropertyDescriptor(${proto}.prototype, 'value').set.call(el, ${JSON.stringify(v)}); el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`;
        if (typed) await ejsq(setVal('confirm-typed', 'HTMLInputElement', typed));
        await ejsq(setVal('confirm-reason', 'HTMLTextAreaElement', reasonText));
        if (!(await until(`!!document.querySelector('dialog[open] [data-testid=confirm-ok]') && !document.querySelector('dialog[open] [data-testid=confirm-ok]').disabled`, 'incident step', 5000))) return false;
        await click('confirm-ok');
        return until(`!document.querySelector('dialog[open]')`, 'incident step', 5000);
      };
      // 1. open in replay
      progress('incident: replay');
      await click('incident-open-replay');
      const replayOpen = await until(`document.querySelector('#incident-tab-replay')?.getAttribute('aria-selected') === 'true'`, 'incident step', 5000);
      // 2. block destination, 3. create exception (scoped, 30 days)
      progress('incident: block');
      await click('incident-block-destination');
      const blocked = await confirmWith('e2e: exfiltration destination');
      progress('incident: exception');
      await click('incident-create-exception');
      const excepted = await confirmWith('e2e: expected transfer');
      // 4. status change with the mandatory resolution note
      const picked = await ejsq(`(() => { const sel = document.getElementById('inc-status'); if (!sel) return false; Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(sel, 'investigating'); sel.dispatchEvent(new Event('change', { bubbles: true })); return sel.value === 'investigating'; })()`);
      let status = false;
      if (picked && await until(`!!document.getElementById('inc-res')`, 'incident step', 5000)) {
        await ejsq(`(() => { const t = document.getElementById('inc-res'); Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(t, 'e2e: investigating the transfer'); t.dispatchEvent(new Event('input', { bubbles: true })); })()`);
        await until(`!!${tid('incident-save-status')} && !${tid('incident-save-status')}.disabled`, 'incident step', 5000);
        await click('incident-save-status');
        status = await until(`!document.getElementById('inc-res')`, 'incident step', 5000);
      }
      progress('incident: kill');
      // 5. kill the session (typed confirmation KILL)
      await click('incident-kill');
      const killedUi = await confirmWith('e2e: stop the exfiltrating session', 'KILL');
      for (let i = 0; i < 30 && engine.store.getSession(sid)?.status !== 'killed'; i++) await wait(100);
      Object.assign(incident, { replayOpen, blocked, excepted, status, killedUi, sessionKilled: engine.store.getSession(sid)?.status === 'killed' });
      progress(`incident response: ${JSON.stringify(incident)}`);
    }
  }
  const killed = engine.store.getSession('e2e-kill')?.status === 'killed';
  writeFileSync(join(outDir, 'report.json'), JSON.stringify({ errors, results, gate, killed, bulk, incident }, null, 2));
  progress('report written, quitting');
  quitting = true;
  app.quit();
}

/**
 * The desktop app is the approver in personal mode. Held actions are pushed to the renderer (in-app modal) and, when the
 * window is not focused, shown as an OS notification. Answers come back only through the gate.respond IPC channel.
 */
function attachGateUi() {
  const engine = rt!.engine;
  // item 8: developer toast when values were removed from a request (counts only, never values)
  engine.on('redaction', (r: { count: number; direction: string }) => { if (r.direction === 'request') win?.webContents.send('toast', { kind: 'redaction', count: r.count }); });
  engine.gateUi = {
    attached: true,
    held: (a: Approval) => {
      win?.webContents.send('gate', { type: 'held', approval: a });
      if (!win || !win.isFocused()) {
        showNotification({
          title: a.request.arguments.access_request ? `Access requested: ${a.agent_type}` : `${a.severity}: ${a.agent_type} wants to run an action`,
          body: `${a.kind}: ${a.request.target}`.slice(0, 240), urgency: a.severity === 'CRITICAL' ? 'critical' : 'normal',
        }, () => { showWindow(); win?.webContents.send('navigate', { page: 'approvals' }); });
      }
    },
    resolved: (a: Approval) => win?.webContents.send('gate', { type: 'resolved', approval: a }),
    asked: (a: Approval) => {
      win?.webContents.send('gate', { type: 'held', approval: a }); // the open card is replaced by one that shows the question
      if (!win || !win.isFocused()) showNotification({ title: `An approver has a question about ${a.agent_type}`, body: (a.asked_info.at(-1)?.question ?? '').slice(0, 240), urgency: 'normal' }, () => { showWindow(); win?.webContents.send('navigate', { page: 'approvals' }); });
    },
  };
}

function showWindow() {
  if (!win) createWindow();
  else { if (win.isMinimized()) win.restore(); win.show(); win.focus(); }
}

function createTray() {
  const icon = nativeImage.createFromPath(join(__dirname, process.platform === 'darwin' ? 'trayTemplate.png' : 'tray.png'));
  if (process.platform === 'darwin') icon.setTemplateImage(true);
  tray = new Tray(icon);
  tray.on('click', () => showWindow());
  updateTray();
}

function updateTray() {
  // The final flush in engine.stop() emits a batch whose deferred tray update would otherwise query the closed store.
  if (!tray || !rt || rt.engine.stopped) return;
  const paused = rt.engine.cfg().monitoring.paused;
  const open = rt.engine.store.countAlerts('open', Date.now() - 24 * 3600_000);
  tray.setToolTip(`Cortextrace — ${paused ? 'monitoring paused' : 'monitoring active'}${open ? ` · ${open} open alerts` : ''}`);
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: paused ? 'Monitoring paused' : 'Monitoring active', enabled: false },
    { label: `${open} open alerts (24h)`, enabled: false },
    { type: 'separator' },
    { label: 'Open Cortextrace', click: () => showWindow() },
    // Resuming restores protection and needs no reason; pausing weakens it, so it opens the app where the reason is asked.
    paused
      ? { label: 'Resume monitoring', click: () => rt!.engine.config.update({ monitoring: { paused: false } }, asUser('Resumed from the tray menu')) }
      : { label: 'Pause monitoring…', click: () => { showWindow(); win?.webContents.send('navigate', { page: 'settings', tab: 'general', action: 'pause' }); } },
    { type: 'separator' },
    { label: 'Quit Cortextrace', click: () => { quitting = true; app.quit(); } },
  ]));
}

function isTrustedUrl(url: string) {
  return isTrustedRendererUrl(url, __dirname, DEV_URL);
}

// ---------- IPC ----------
// Every channel has a zod schema; arguments that do not parse are refused before any handler runs (item 34).
const n = z.number().finite();
const s = z.string().max(4096);
const reason = z.string().max(2000).nullish();
const eventQueryArgs = z.object({
  from: n.optional(), to: n.optional(), agent_id: s.optional(), agent_type: s.optional(), session_id: s.optional(), correlation_id: s.optional(),
  types: z.array(z.enum(EVENT_TYPES)).max(64).optional(), sources: z.array(z.enum(SOURCES)).max(16).optional(),
  min_severity: z.enum(SEVERITIES).optional(), search: z.string().max(200).optional(), limit: n.optional(), offset: n.optional(),
  order: z.enum(['asc', 'desc']).optional(),
});
const none = z.object({});
const range = z.object({ from: n, to: n });

const refId = z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/);
const detectorMode = z.enum(['redact', 'block', 'log_only']);
const IPC_SCHEMAS: Record<Channel, z.ZodType> = {
  'broker.status': none,
  'broker.vault_save': z.object({ vault_id: refId, config: z.record(z.string(), z.unknown()), reason }),
  'broker.vault_remove': z.object({ vault_id: refId, reason }),
  'broker.vault_test': z.object({ vault_id: refId }),
  'broker.credential_set': z.object({ name: z.string().regex(/^[A-Za-z0-9._/-]{1,190}$/), value: z.string().min(1).max(16384), reason }),
  'broker.credential_remove': z.object({ name: z.string().regex(/^[A-Za-z0-9._/-]{1,190}$/), reason }),
  'broker.ref_save': z.object({ ref_id: refId, vault_id: refId, path: z.string().min(1).max(500), kind: z.enum(['static', 'dynamic']), scope_agents: z.array(z.string().min(1).max(64)).max(50), scope_users: z.array(z.string().min(1).max(200)).max(200), purpose: z.string().min(1).max(500), max_ttl_s: z.number().int().positive().max(86400), reason }),
  'broker.ref_remove': z.object({ ref_id: refId, reason }),
  'broker.revoke': z.object({ token_id: s, reason: z.string().min(1).max(2000) }),
  'broker.usage': z.object({ ref_id: refId }),
  'broker.choose_ttl': z.object({ approval_id: s, ttl_s: z.number().int().positive().max(86400) }),
  'broker.scan': none,
  'broker.rawkey_migrate': z.object({ finding_id: s, ref_id: refId.nullable(), reason }),
  'redaction.test': z.object({ text: z.string().max(64 * 1024) }),
  'redaction.log': z.object({ limit: z.number().int().min(1).max(500).optional() }),
  'redaction.settings': none,
  'redaction.ca': none,
  'redaction.ca_remove': z.object({ reason }),
  'exposure.list': none,
  'destination.block': z.object({ host: z.string().min(1).max(253), reason: z.string().min(1).max(2000) }),
  'detection.mark_expected': z.object({ secret: z.string().min(1).max(200), host: z.string().min(1).max(253), agent_type: z.string().max(64).nullable().optional(), detection_id: z.string().max(64).nullable().optional(), reason: z.string().min(1).max(2000) }),
  overview: range, analytics: range,
  events: eventQueryArgs, 'events.count': eventQueryArgs,
  event: z.object({ id: s }),
  agents: none, processes: none, system: none, rules: none, 'config.get': none, integrations: none,
  'maintenance.integrity': none, 'maintenance.retention': z.object({ reason }), 'maintenance.rediscover': none,
  'export.diagnostics': none, 'open.dataDir': none, 'app.quit': none, 'security.status': none, 'audit.verify': none, 'audit.export': none, 'selftest.run': none,
  'export.save': z.object({ name: z.string().min(1).max(200), mime: z.string().max(100), text: z.string().max(20_000_000).optional(), base64: z.string().max(28_000_000).optional() }),
  'agent.trust': z.object({ agent_id: s, trust: z.enum(['trusted', 'untrusted', 'unknown']), reason }),
  sessions: z.object({ agent_id: s.optional(), active_since: n.optional(), limit: n.optional() }),
  session: z.object({ id: s }),
  detections: z.object({ from: n.optional(), agent_id: s.optional(), session_id: s.optional(), min_severity: z.enum(SEVERITIES).optional(), limit: n.optional() }),
  alerts: z.object({ status: z.enum(['open', 'acknowledged', 'suppressed']).optional(), from: n.optional() }),
  'alert.status': z.object({ alert_id: s, status: z.enum(['open', 'acknowledged', 'suppressed']), reason }),
  graph: z.object({ from: n.optional(), session_id: s.optional(), agent_id: s.optional() }),
  inventory: z.object({ kind: z.string().max(64) }),
  'config.update': z.object({ patch: z.record(z.string(), z.unknown()), reason }),
  'integration.set': z.object({ adapter_id: s, integration_id: s, install: z.boolean(), reason }),
  'export.events': z.object({ query: eventQueryArgs.optional(), format: z.enum(['jsonl', 'csv']).optional() }),
  'open.path': z.object({ path: s }),
  'audit.list': z.object({ category: z.enum(AUDIT_CATEGORIES).optional(), subject: s.optional(), action: s.optional(), actor: s.optional(), cursor: n.optional(), limit: n.optional() }),
  'audit.get': z.object({ seq: z.number().int().positive() }),
  'gate.pending': none,
  'gate.respond': z.object({ approval_id: s, verdict: z.enum(VERDICTS), reason, confirmed: z.boolean().optional() }),
  'gate.bulk': z.object({ approval_ids: z.array(s).min(1).max(100), verdict: z.enum(VERDICTS), reason }),
  'gate.decisions': z.object({ cursor: n.optional(), limit: n.optional(), session_id: s.optional(), decision: z.enum(['allow', 'ask', 'deny']).optional() }),
  'gate.similar': z.object({ approval_id: s }),
  'gate.answer': z.object({ approval_id: s, answer: z.string().trim().min(1).max(2000) }),
  'policy.list': none,
  'policy.get': z.object({ policy_id: s, version: z.number().int().positive().optional() }),
  'policy.versions': z.object({ policy_id: s }),
  'policy.lint': z.object({ yaml: z.string().max(256 * 1024) }),
  'policy.save': z.object({ yaml: z.string().min(1).max(256 * 1024), comment: z.string().min(1).max(2000), reason }),
  'policy.test': z.object({ yaml: z.string().max(256 * 1024), action: z.record(z.string(), z.unknown()).optional(), event_id: s.optional() }),
  'policy.promote': z.object({ policy_id: s, reason }),
  'policy.rollback': z.object({ policy_id: s, version: z.number().int().positive(), comment: z.string().min(1).max(2000), reason }),
  'policy.remove': z.object({ policy_id: s, reason }),
  'policy.dryrun': z.object({ policy_id: s, days: z.number().int().min(1).max(30).optional() }),
  'session.kill': z.object({ session_id: s, reason: z.string().min(1).max(2000), confirm: z.literal(true) }),
  'compliance.frameworks': none,
  'compliance.status': z.object({ framework: z.string().regex(/^[a-z0-9_]{2,32}$/), from: n.optional(), to: n.optional() }),
  'compliance.generate': z.object({ framework: z.string().regex(/^[a-z0-9_]{2,32}$/), from: n, to: n, mode: z.enum(['summary', 'full']), identify_users: z.boolean().optional(), reason }),
  'compliance.packs': z.object({ framework: s.optional() }),
  'compliance.pack_export': z.object({ pack_id: z.string().regex(/^ep-[0-9a-f-]{36}$/) }),
  'compliance.pack_remove': z.object({ pack_id: z.string().regex(/^ep-[0-9a-f-]{36}$/), reason }),
  'marketplace.catalog': z.object({ search: z.string().max(200).optional(), type: z.enum(['gate_policy', 'detection_rule', 'compliance_mapping', 'mcp_reputation', 'egress_template']).optional() }),
  'marketplace.refresh': none,
  'marketplace.item': z.object({ item_id: z.string().regex(/^[a-z0-9._-]{1,120}$/) }),
  'marketplace.install': z.object({ pack_id: z.string().regex(/^[a-z0-9-]{2,24}$/), reason }),
  'marketplace.install_file': z.object({ reason }),
  'marketplace.promote': z.object({ item_id: z.string().regex(/^[a-z0-9._-]{1,120}$/), reason }),
  'marketplace.uninstall': z.object({ pack_id: z.string().regex(/^[a-z0-9-]{2,24}$/), reason }),
  'marketplace.trust_key': z.object({ public_key: z.string().regex(/^[A-Za-z0-9+/]{43}=$/), label: z.string().max(100), reason }),
  'egress.status': none,
  'egress.rules': z.object({ scope: s.optional() }),
  'egress.rule_add': z.object({ scope: z.string().min(1).max(64), host_pattern: z.string().max(253).nullable(), cidr: z.string().max(64).nullable(), port: z.number().int().min(1).max(65535).nullable(), action: z.enum(['allow', 'deny']), reason }),
  'egress.rule_remove': z.object({ rule_id: s, reason }),
  'egress.proposal': z.object({ agent_type: z.string().min(1).max(64) }),
  'egress.enforce': z.object({ accept: z.array(z.object({ scope: z.string().min(1).max(64), host: z.string().min(1).max(253), port: z.number().int().min(1).max(65535), source: z.enum(['learned', 'template']) })).max(2000), reason }),
  'egress.blocked': none,
  'egress.request_access': z.object({ blocked_id: s }),
  // WS-G
  baselines: z.object({ scope: s.optional(), prefix: s.optional() }),
  'anomaly.feedback': z.object({ scope: s, feature: z.string().min(1).max(64), value: s, reason }),
  canaries: none,
  'canaries.deploy': z.object({ kinds: z.array(z.enum(CANARY_KINDS)).max(8).optional(), reason }),
  'canaries.retire': z.object({ reason }),
  usage: z.object({ group_by: z.enum(['user', 'agent', 'model', 'session', 'day']).optional(), from: n.optional(), to: n.optional() }),
  budgets: none,
  'budget.save': z.object({ budget_id: s.optional(), scope_type: z.enum(['user', 'agent', 'team', 'project']), scope_id: z.string().min(1).max(500), period: z.enum(['daily', 'monthly']), limit_usd: z.number().positive().max(1e9), hard_stop: z.boolean(), reason }),
  'budget.remove': z.object({ budget_id: s, reason }),
  'session.pause': z.object({ session_id: s, reason }),
  'session.resume': z.object({ session_id: s, reason }),
  snapshots: z.object({ session_id: s }),
  'rollback.plan': z.object({ session_id: s, scope: z.enum(['session', 'point', 'files']), point: n.optional(), files: z.array(z.string().max(4096)).max(10_000).optional() }),
  'rollback.run': z.object({ session_id: s, scope: z.enum(['session', 'point', 'files']), point: n.optional(), files: z.array(z.string().max(4096)).max(10_000).optional(), reason, confirm: z.literal(true) }),
  replay: z.object({ session_id: s, after_ts: n.optional(), limit: n.optional() }),
  'replay.content': z.object({ session_id: s, blob: z.string().length(64), reason }),
  'sandbox.status': none,
  'sandbox.run': z.object({ profile: z.enum(PROFILES).optional(), command: z.array(z.string().min(1).max(4096)).min(1).max(64), project: z.string().min(1).max(1024), agent_type: z.string().max(64).regex(/^[a-zA-Z0-9._-]+$/).optional(), reason }),
  'sandbox.changes': z.object({ run_id: s }),
  'sandbox.merge': z.object({ run_id: s, accept: z.array(z.string().max(4096)).max(100_000), reason }),
  'sandbox.stop': z.object({ run_id: s }),
  'pick.folder': none,
  'offline.bundles': none,
  'offline.import': z.object({ reason }),
  // WS-B
  'mcp.list': none, 'mcp.get': z.object({ server_id: s }),
  'mcp.set_status': z.object({ server_id: s, status: z.enum(['allowed', 'blocked', 'pending_review', 'allowed_on_selected']), scope: z.object({ devices: z.array(z.string().max(128)).max(500).optional(), groups: z.array(z.string().max(128)).max(100).optional() }).default({}), reason }),
  'mcp.manifest_decide': z.object({ server_id: s, sha256: z.string().regex(/^[0-9a-f]{64}$/), verdict: z.enum(['approve', 'block']), reason }),
  'mcp.diff': z.object({ server_id: s, from: s.default('approved'), to: s.default('current') }),
  'mcp.discover': none,
  'mcp.rewrite': z.object({ file: s, names: z.array(s).max(500).nullable().default(null), reason }),
  'mcp.restore': z.object({ file: s, names: z.array(s).max(500).nullable().default(null), reason }),
  'packages.list': z.object({ risk: z.enum(['high', 'medium', 'all']).optional(), limit: n.optional() }),
  'packages.check': z.object({ packages: z.array(z.object({ ecosystem: z.enum(['npm', 'pypi', 'cargo', 'go', 'rubygems', 'brew', 'other']), name: z.string().min(1).max(214), version: z.string().max(100).nullish() })).min(1).max(500) }),
  'classification.list': none,
  'classification.save': z.object({ rule_id: s.nullish(), pattern_type: z.enum(['path', 'repo', 'file_glob', 'marker', 'dlp_label']), pattern: z.string().min(1).max(1024), label: z.enum(DATA_CLASSES), priority: z.number().int().min(0).max(1000).optional(), reason }),
  'classification.remove': z.object({ rule_id: s, reason }),
  'classification.test': z.object({ path: z.string().max(2048).optional(), repo: z.string().max(512).optional() }),
  'llm.providers': none,
  'llm.save': z.object({ endpoint_id: s.nullish(), provider: z.string().min(1).max(64), host_pattern: z.string().min(1).max(253), region: z.string().max(64).nullish(), models: z.array(z.string().max(200)).max(200).default([]), status: z.enum(['approved', 'blocked', 'under_review']), reason }),
  'llm.remove': z.object({ endpoint_id: s, reason }),
  'llm.shadow': none, 'llm.shadow_dismiss': z.object({ host: z.string().min(1).max(253) }),
  'intel.status': none, 'intel.indicators': z.object({ type: s.optional(), limit: n.optional() }), 'intel.matches': none, 'intel.sync': none,
  'intel.import': z.object({ text: z.string().min(2).max(20 * 1024 * 1024), source: z.string().max(64).default('import'), reason }),
  'intel.suppress': z.object({ indicator_id: s, reason: z.string().min(1).max(500) }),
  'intel.retrohunt': z.object({ days: z.number().int().min(1).max(90).optional() }),
  'identity.list': z.object({ agent_type: s.optional() }), 'identity.exceptions': none,
  'identity.exception_request': z.object({ agent_type: z.string().min(1).max(64), binary_sha256: s.nullish(), reason: z.string().min(1).max(1000), days: z.number().int().min(1).max(90).default(7) }),
  'identity.exception_decide': z.object({ exception_id: s, approve: z.boolean() }),
  'injection.recent': z.object({ session_id: s.optional(), limit: n.optional() }), 'injection.chain': z.object({ session_id: s }),
  'injection.false_positive': z.object({ sha256: z.string().regex(/^[0-9a-f]{64}$/), detectors: z.array(z.string().max(64)).max(32).default([]) }),
  'git.hooks_status': none, 'git.hooks_install': z.object({ reason }), 'git.hooks_remove': z.object({ reason }),
  'consent.status': z.object({ language: z.string().max(16).optional() }).optional().default({}),
  'consent.give': z.object({ choices: z.record(z.string().max(64), z.boolean()), language: z.string().max(16).optional(), notice_version: z.string().max(80).optional() }),
  'consent.defer': none,
  'consent.withdraw': z.object({ items: z.array(z.string().max(64)).min(1).max(20), comment: z.string().max(2000).optional(), share_comment: z.boolean().optional() }),
  'consent.list': z.object({ user: s.optional(), device: s.optional(), status: z.string().max(20).optional() }),
  'consent.export': none, 'notice.versions': none,
  'escalation.list': z.object({ status: z.enum(['open', 'acknowledged', 'resolved']).optional() }),
  'escalation.ack': z.object({ id: s, note: z.string().max(2000).optional() }),
  'escalation.resolve': z.object({ id: s, resolution: z.enum(['re_consented', 'exception_granted', 'device_retired', 'other']), note: z.string().min(1).max(2000), exception_expires_at: n.optional() }),
  'backup.status': none, 'backup.run': none, 'backup.verify': none,
  'hold.create': z.object({ users: z.array(s).max(50).optional(), devices: z.array(s).max(50).optional(), incidents: z.array(s).max(50).optional(), reason: z.string().min(1).max(2000) }),
  'hold.release': z.object({ id: s, reason: z.string().min(1).max(2000) }),
  'governance.rotate_key': z.object({ reason: z.string().min(1).max(2000) }),
  // ---- WS-E integrations ----
  'sensor.status': none, 'sensor.commands': none,
  'rules.list': none, 'rules.detail': z.object({ id: s }), 'coverage.attack': none,
  'rules.import': z.object({ yaml: z.string().min(1).max(64 * 1024), field_map: z.record(z.string().max(100), z.string().max(100)).default({}), reason }),
  'rules.enable': z.object({ id: s, enabled: z.boolean(), reason }), 'rules.remove': z.object({ id: s, reason }),
  'siem.list': none, 'siem.save': z.object({ id: s.optional(), name: z.string().min(1).max(200), config: z.record(z.string(), z.unknown()), enabled: z.boolean().optional(), reason }),
  'siem.remove': z.object({ id: s, reason }), 'siem.test': z.object({ id: s }), 'siem.replay': z.object({ id: s, from: n }), 'siem.dlq': z.object({ id: s }), 'siem.retry': z.object({ id: s }),
  'connector.list': z.object({ kind: z.enum(['idp', 'mdm', 'mail', 'channel']) }),
  'connector.save': z.object({ kind: z.enum(['idp', 'mdm', 'mail', 'channel']), id: s.optional(), name: z.string().min(1).max(200), config: z.record(z.string(), z.unknown()), enabled: z.boolean().optional(), reason }),
  'connector.remove': z.object({ kind: z.enum(['idp', 'mdm', 'mail', 'channel']), id: s, reason }),
  'connector.test': z.object({ kind: z.enum(['idp', 'mdm', 'mail', 'channel']), id: s }),
  'connector.sync': z.object({ kind: z.enum(['idp', 'mdm']), id: s }),
  'identity.users': z.object({ search: z.string().max(200).optional(), risk: z.enum(['none', 'low', 'medium', 'high']).optional() }), 'identity.user': z.object({ id: s }),
  'identity.revoke': z.object({ connector_id: s, user_id: s, reason: z.string().min(1).max(2000), confirm: z.literal(true) }),
  'notify.routes': none, 'notify.deliveries': none, 'notify.retry': z.object({ id: s }), 'notify.send_test': z.object({ id: s }),
  'notify.route_save': z.object({ route: z.record(z.string(), z.unknown()), reason }), 'notify.route_remove': z.object({ id: s, reason }),
  'posture': z.object({ scope: z.string().max(200).optional(), days: z.number().int().min(1).max(90).optional() }),
  'labels.list': none, 'labels.save': z.object({ source: z.string().min(1).max(32), external_label_id: z.string().min(1).max(200), external_name: z.string().min(1).max(200), classification: z.enum(['public', 'internal', 'confidential', 'restricted']), reason }),
  'labels.remove': z.object({ source: z.string().min(1).max(32), id: s, reason }),
  'mdm.devices': none, 'mdm.deploy': z.object({ connector_id: s, package: z.record(z.string(), z.unknown()), reason: z.string().min(1).max(2000), confirm: z.literal(true) }),
  'deploy.packages': z.object({ server_url: z.string().max(500), mode: z.enum(['personal', 'managed']).optional(), team_id: z.string().max(20).optional(), ca_sha256: z.string().max(64).optional() }),
  'ai.list': z.object({ kind: z.string().max(40).optional(), approved: z.string().max(20).optional() }), 'ai.scan': none, 'ai.shadow': none, workloads: none, 'accounts.sessions': none,
  'ai.approve': z.object({ device_id: s, kind: z.string().max(40), name: z.string().max(300), approval: z.enum(['approved', 'blocked', 'unreviewed']), reason }),
};

type Handler = (args: any) => unknown | Promise<unknown>;

/** The person at the desktop owns this machine: in personal mode they hold the admin role. Fleet roles arrive in M4. */
let desktopUser = 'local-user';
try { desktopUser = userInfo().username; } catch { /* keep default */ }
const asUser = (r?: string | null): ChangeContext => ({ actor: { type: 'user', id: desktopUser, role: 'admin', via: 'desktop' }, reason: r ?? null });

function registerIpc() {
  const e = () => rt!.engine;
  const handlers: Record<Channel, Handler> = {
    overview: ({ from, to }) => e().overview(from, to),
    events: (q) => e().store.queryEvents(q),
    'events.count': (q) => e().store.countEvents(q),
    event: ({ id }) => e().store.getEvent(id),
    agents: () => e().store.listAgents(),
    'agent.trust': ({ agent_id, trust, reason: r }) => { e().setAgentTrust(agent_id, trust, asUser(r)); return true; },
    sessions: (q) => e().store.listSessions({ agent_id: q.agent_id, active_since: q.active_since, limit: q.limit ?? 1000 }),
    session: ({ id }) => ({ session: e().store.getSession(id), detections: e().store.queryDetections({ session_id: id, limit: 2000 }) }),
    detections: (q) => e().store.queryDetections({ ...q, limit: q.limit ?? 2000 }),
    alerts: (q) => e().store.listAlerts({ status: q.status, from: q.from, limit: 2000 }),
    'alert.status': ({ alert_id, status, reason: r }) => { e().setAlertStatus(alert_id, status, asUser(r)); updateTray(); return true; },
    graph: (q) => e().graph({ from: q.from ?? 0, session_id: q.session_id, agent_id: q.agent_id }),
    processes: () => e().processTree(),
    system: () => e().systemHealth(),
    analytics: ({ from, to }) => analytics(from, to),
    inventory: ({ kind }) => e().store.listInventory(kind),
    rules: () => ({ rules: RULES.map(({ pattern, exclude, ...r }) => ({ ...r, pattern: pattern.source })), default_policies: DEFAULT_POLICIES }),
    'config.get': () => ({ config: e().cfg(), managed: e().config.managedKeys(), error: e().config.lastError, data_dir: app.getPath('userData'), api_port: rt!.api ? e().cfg().api.port : null, otlp_port: rt!.otlp ? e().cfg().monitoring.otlp.port : null, startup_errors: rt!.errors, version: app.getVersion(), platform: process.platform, device_id: e().deviceId }),
    'config.update': ({ patch, reason: r }) => e().config.update(patch, asUser(r)),
    integrations: () => e().integrations(),
    'integration.set': ({ adapter_id, integration_id, install, reason: r }) => e().installIntegration(adapter_id, integration_id, install, asUser(r)),
    'maintenance.integrity': () => e().integrity(),
    'maintenance.retention': ({ reason: r }) => { e().retention(asUser(r)); return e().store.stats(); },
    'maintenance.rediscover': () => { e().discoverInstalled(); return true; },
    'export.events': async ({ query, format }) => {
      const fmt = format === 'csv' ? 'csv' : 'jsonl';
      const r = await dialog.showSaveDialog(win!, { defaultPath: `cortextrace-events-${new Date().toISOString().slice(0, 10)}.${fmt}`, filters: [{ name: fmt.toUpperCase(), extensions: [fmt] }] });
      if (r.canceled || !r.filePath) return null;
      const count = await e().exportEvents(query ?? {}, fmt, r.filePath);
      e().auditExport('events', r.filePath, count, asUser());
      return { file: r.filePath, count };
    },
    'export.diagnostics': async () => {
      const r = await dialog.showSaveDialog(win!, { defaultPath: `cortextrace-diagnostics-${Date.now()}.json` });
      if (r.canceled || !r.filePath) return null;
      writeFileSync(r.filePath, JSON.stringify(e().diagnostics(), null, 2), { mode: 0o600 });
      e().auditExport('diagnostics', r.filePath, null, asUser());
      return { file: r.filePath };
    },
    'open.dataDir': () => shell.openPath(app.getPath('userData')),
    'open.path': ({ path }) => shell.showItemInFolder(path),
    'app.quit': () => { quitting = true; app.quit(); },
    'security.status': () => e().securityStatus(),
    'audit.list': (q) => e().audit.list(q),
    'audit.get': ({ seq }) => e().audit.get(seq),
    'audit.verify': () => e().verifyAudit(),
    'audit.export': async () => {
      const r = await dialog.showSaveDialog(win!, { defaultPath: `cortextrace-audit-${new Date().toISOString().slice(0, 10)}.jsonl`, filters: [{ name: 'JSONL', extensions: ['jsonl'] }] });
      if (r.canceled || !r.filePath) return null;
      // The export is audited first, so the exported file contains its own export entry.
      e().auditExport('audit', r.filePath, null, asUser());
      return { file: r.filePath, ...(await e().audit.export(r.filePath)) };
    },
    // ---- gate and approvals (items 1, 3): the only place a held action can be answered ----
    'gate.pending': () => e().gate.pending(),
    'gate.respond': ({ approval_id, verdict, reason: r, confirmed }) => e().gate.respond(approval_id, verdict, { ...asUser(r), confirmed, channel: 'desktop' }),
    'gate.bulk': ({ approval_ids, verdict, reason: r }) => e().gate.respondBulk(approval_ids, verdict, asUser(r)),
    'gate.decisions': (q) => e().gate.decisions(q),
    'gate.answer': ({ approval_id, answer }) => e().answerApprovalInfo(approval_id, answer),
    'gate.similar': ({ approval_id }) => {
      const a = e().gate.approvals.get(approval_id);
      return a ? e().gate.similar(actionHash(a.request)) : [];
    },
    // ---- gate policies (item 2) ----
    'policy.list': () => ({ managed: e().cfg().policy.require_signature, unsigned: e().policies.unsigned, policies: e().policies.list(), integrity: e().policies.integrityProblems, dir: e().cfg().policy.dir ?? join(e().dataDir, 'policies') }),
    'policy.get': ({ policy_id, version }) => e().policies.version(policy_id, version),
    'policy.versions': ({ policy_id }) => e().policies.versions(policy_id),
    'policy.lint': ({ yaml }) => e().lintPolicies(yaml),
    'policy.save': ({ yaml, comment, reason: r }) => e().savePolicies(yaml, comment, asUser(r)),
    'policy.test': ({ yaml, action, event_id }) => e().testPolicies(yaml, { action: action as any, event_id }),
    'policy.promote': ({ policy_id, reason: r }) => e().promotePolicy(policy_id, asUser(r)),
    'policy.rollback': ({ policy_id, version, comment, reason: r }) => e().rollbackPolicy(policy_id, version, comment, asUser(r)),
    'policy.remove': ({ policy_id, reason: r }) => { e().removePolicy(policy_id, asUser(r)); return true; },
    'policy.dryrun': ({ policy_id, days }) => e().dryRunReport(policy_id, days ?? 7),
    // ---- kill switch (item 4): reason and explicit confirmation required ----
    'session.kill': ({ session_id, reason: r }) => e().killSession(session_id, asUser(r)),
    'selftest.run': () => e().selfTest(asUser('guided onboarding self-test')),
    // generated files (reports, incident exports, graph images): the person picks the place; nothing is written silently
    'export.save': async ({ name, mime, text, base64 }) => {
      if (text == null && base64 == null) throw new Error('nothing to save');
      const ext = (/\.([a-z0-9]{1,5})$/i.exec(name)?.[1] ?? 'txt').toLowerCase();
      const r = await dialog.showSaveDialog(win!, { defaultPath: name.replace(/[\\/:*?"<>|]/g, '_'), filters: [{ name: ext.toUpperCase(), extensions: [ext] }] });
      if (r.canceled || !r.filePath) return null;
      const data = text != null ? Buffer.from(text, 'utf8') : Buffer.from(base64!, 'base64');
      writeFileSync(r.filePath, data, { mode: 0o600 });
      e().auditExport('report', r.filePath, data.length, asUser());
      void mime;
      return { file: r.filePath, bytes: data.length };
    },
    // ---- egress (item 15) ----
    // ---- secrets broker, vaults, redaction, exposure (WS-A, items 5 to 8) ----
    'broker.status': () => e().hub.status(),
    'broker.vault_save': ({ vault_id, config, reason: r }) => e().hub.broker.saveVault(vault_id, config, asUser(r)),
    'broker.vault_remove': ({ vault_id, reason: r }) => { e().hub.broker.removeVault(vault_id, asUser(r)); return true; },
    'broker.vault_test': ({ vault_id }) => e().hub.broker.testVault(vault_id),
    'broker.credential_set': ({ name, value, reason: r }) => { e().hub.setCredential(name, value, asUser(r)); return true; },
    'broker.credential_remove': ({ name, reason: r }) => { e().hub.removeCredential(name, asUser(r)); return true; },
    'broker.ref_save': ({ reason: r, ...ref }) => e().hub.broker.saveRef(ref, asUser(r)),
    'broker.ref_remove': ({ ref_id, reason: r }) => { e().hub.broker.removeRef(ref_id, asUser(r)); return true; },
    'broker.revoke': ({ token_id, reason: r }) => e().hub.broker.revoke(token_id, 'manual', asUser(r)),
    'broker.usage': ({ ref_id }) => e().hub.broker.usage(ref_id),
    'broker.choose_ttl': ({ approval_id, ttl_s }) => { e().hub.broker.chooseTtl(approval_id, ttl_s); return true; },
    'broker.scan': () => e().hub.scanRawKeys(),
    'broker.rawkey_migrate': ({ finding_id, ref_id, reason: r }) => { e().hub.resolveRawKey(finding_id, ref_id, asUser(r)); return true; },
    'redaction.test': ({ text }) => e().hub.test(text),
    'redaction.log': ({ limit }) => e().store.queryEvents({ types: ['redaction_applied'], limit: limit ?? 200, order: 'desc' }),
    'redaction.settings': () => ({ ...e().hub.detectors(), hosts: e().cfg().redaction.hosts, reversible: e().cfg().redaction.reversible, enabled: e().cfg().redaction.enabled }),
    'redaction.ca': () => e().hub.caInfo(),
    'redaction.ca_remove': ({ reason: r }) => { e().hub.removeCa(asUser(r)); return true; },
    'exposure.list': () => e().hub.exposures(),
    'destination.block': ({ host, reason: r }) => e().blockDestination(host, asUser(r)),
    'detection.mark_expected': ({ reason: r, ...q }) => e().hub.markExpected(q, asUser(r)),
    // ---- compliance evidence packs (item 29) and rule marketplace (item 36) ----
    'compliance.frameworks': () => ({ items: e().compliance.frameworks(), tasks: e().compliance.tasks(), signing_key: { key_id: e().compliance.signingKey().public.key_id, fingerprint: e().compliance.signingKey().fingerprint } }),
    'compliance.status': async ({ framework, from, to }) => ({ ...(await e().compliance.status(framework, from, to)), trend: e().compliance.trend(framework, 30) }),
    'compliance.generate': ({ framework, from, to, mode, identify_users, reason: r }) => e().compliance.generate(framework, { from, to, mode, identify_users }, asUser(r)),
    'compliance.packs': ({ framework }) => e().compliance.packs(framework),
    'compliance.pack_export': async ({ pack_id }) => {
      const r = await dialog.showSaveDialog(win!, { defaultPath: `cortextrace-evidence-${pack_id}.json`, filters: [{ name: 'Evidence bundle', extensions: ['json'] }] });
      if (r.canceled || !r.filePath) return null;
      writeFileSync(r.filePath, JSON.stringify(e().compliance.bundle(pack_id)), { mode: 0o600 });
      e().audit.append({ actor: asUser().actor, action: 'compliance.pack_exported', category: 'data_lifecycle', target: pack_id, subject: null, reason: null });
      return r.filePath;
    },
    'compliance.pack_remove': ({ pack_id, reason: r }) => { e().compliance.removePack(pack_id, asUser(r)); return true; },
    'marketplace.catalog': ({ search, type }) => ({ ...e().marketplace.catalog({ search, type }), installed: e().marketplace.items(), trusted_keys: e().marketplace.trustedKeys().map((k) => ({ key_id: k.key_id, label: k.label, pinned: k.pinned })), source_url: e().cfg().marketplace.source_url, auto_update: e().cfg().marketplace.auto_update }),
    'marketplace.refresh': () => e().marketplace.refresh(),
    'marketplace.item': ({ item_id }) => e().marketplace.item(item_id),
    'marketplace.install': ({ pack_id, reason: r }) => e().marketplace.installFromIndex(pack_id, asUser(r)),
    // the file is read here in the main process (a path never comes from the renderer); it is verified like any other pack
    'marketplace.install_file': async ({ reason: r }) => {
      const pick = await dialog.showOpenDialog(win!, { properties: ['openFile'], filters: [{ name: 'Signed rule pack', extensions: ['json'] }] });
      const file = pick.filePaths[0];
      if (pick.canceled || !file) return null;
      if (statSync(file).size > 2 * 1024 * 1024) throw new Error('that file is larger than 2 MB');
      return e().marketplace.install(readFileSync(file, 'utf8'), asUser(r));
    },
    'marketplace.promote': ({ item_id, reason: r }) => e().marketplace.promote(item_id, asUser(r)),
    'marketplace.uninstall': ({ pack_id, reason: r }) => e().marketplace.uninstall(pack_id, asUser(r)),
    // pinning a publisher key is a weakening change: config.update asks for the admin role and a reason
    'marketplace.trust_key': ({ public_key, label, reason: r }) => {
      const key_id = keyIdOf(public_key);
      const cur = e().cfg().marketplace.trusted_keys.filter((k) => k.key_id !== key_id);
      return e().config.update({ marketplace: { trusted_keys: [...cur, { key_id, public_key, label }] } }, asUser(r)).marketplace.trusted_keys;
    },
    'egress.status': () => ({ mode: e().cfg().egress.mode, port: e().cfg().egress.port, listening: e().proxy.server.listening, sessions: e().proxy.activeSessions(), learn_days: e().cfg().egress.learn_days, learn_started_at: e().cfg().egress.learn_started_at }),
    'egress.rules': ({ scope }) => e().egress.rules(scope),
    'egress.rule_add': ({ reason: r, ...rule }) => e().addEgressRule({ ...rule, expires_at: null, source: 'manual' }, asUser(r)),
    'egress.rule_remove': ({ rule_id, reason: r }) => { e().removeEgressRule(rule_id, asUser(r)); return true; },
    'egress.proposal': ({ agent_type }) => e().egressProposal(agent_type),
    'egress.enforce': ({ accept, reason: r }) => e().enforceEgress(accept, asUser(r)),
    'egress.blocked': () => e().blockedConnections(),
    'egress.request_access': ({ blocked_id }) => e().requestEgressAccess(blocked_id),
    // ---- WS-G: every state change below is a control action (admin and reason, audited) and exists only here and on the control socket ----
    baselines: ({ scope, prefix }) => (scope ? e().adv.model.summary(scope) : { scopes: e().adv.model.listScopes(prefix ?? '') }),
    'anomaly.feedback': ({ scope, feature, value, reason: r }) => e().adv.markExpected(scope, feature, value, asUser(r)),
    canaries: () => e().adv.canaryList(),
    'canaries.deploy': ({ kinds, reason: r }) => e().adv.deployCanaries(asUser(r), kinds),
    'canaries.retire': ({ reason: r }) => e().adv.retireCanaries(asUser(r)),
    usage: ({ group_by, from, to }) => { const t = to ?? Date.now(), f = from ?? t - 30 * 86400_000; return { group_by: group_by ?? 'agent', from: f, to: t, items: e().adv.usage.summary({ group_by: group_by ?? 'agent', from: f, to: t }), daily: e().adv.usage.daily(f, t), paused: e().adv.pausedSessions() }; },
    budgets: () => e().adv.usage.budgets().map((b) => ({ ...b, spent_usd: e().adv.usage.spent(b) })),
    'budget.save': ({ reason: r, ...b }) => e().adv.saveBudget(b, asUser(r)),
    'budget.remove': ({ budget_id, reason: r }) => e().adv.removeBudget(budget_id, asUser(r)),
    'session.pause': ({ session_id, reason: r }) => e().adv.pauseSession(session_id, asUser(r)),
    'session.resume': ({ session_id, reason: r }) => e().adv.resumeSession(session_id, asUser(r)),
    snapshots: ({ session_id }) => e().adv.snapshots(session_id),
    'rollback.plan': ({ session_id, scope, point, files }) => e().adv.rollbackPlan(session_id, scope, { point, files }),
    'rollback.run': ({ session_id, scope, point, files, reason: r }) => e().adv.rollback(session_id, scope, { point, files }, asUser(r)),
    replay: ({ session_id, after_ts, limit }) => e().adv.replay(session_id, { after_ts, limit }),
    'replay.content': ({ session_id, blob, reason: r }) => e().adv.replayContent(session_id, blob, asUser(r)),
    'sandbox.status': () => e().adv.sandboxStatus(),
    'sandbox.run': ({ reason: r, ...i }) => e().adv.sandboxRun(i, asUser(r)),
    'sandbox.changes': ({ run_id }) => e().adv.sandboxChanges(run_id),
    'sandbox.merge': ({ run_id, accept, reason: r }) => e().adv.sandboxMerge(run_id, accept, asUser(r)),
    'sandbox.stop': ({ run_id }) => e().adv.sandboxStop(run_id),
    'pick.folder': async () => { const r = await dialog.showOpenDialog(win!, { properties: ['openDirectory'] }); return r.canceled ? null : r.filePaths[0] ?? null; },
    'offline.bundles': () => ({ air_gapped: e().cfg().mode.air_gapped, bundles: e().adv.bundles() }),
    'offline.import': async ({ reason: r }) => {
      const pick = await dialog.showOpenDialog(win!, { properties: ['openFile'], filters: [{ name: 'CorteXtrace bundle', extensions: ['ctbundle', 'json'] }] });
      if (pick.canceled || !pick.filePaths[0]) return null;
      if (statSync(pick.filePaths[0]).size > 16 * 1024 * 1024) throw new Error('bundle is too large');
      return e().adv.importBundle(readFileSync(pick.filePaths[0], 'utf8'), asUser(r));
    },
    // ---- WS-B (items 9 to 14, 16, 40, 42, 45). State changes are audited in the service; weakenings need an admin and a reason. ----
    'mcp.list': () => e().supply.mcp.list(),
    'mcp.get': ({ server_id }) => { const m = e().supply.mcp; const sv = m.get(server_id); return sv ? { ...sv, tools: m.tools(server_id), manifests: m.manifests(server_id), snapshots: m.snapshots(server_id), verdict: m.shimVerdict(server_id) } : null; },
    'mcp.set_status': ({ server_id, status, scope, reason: r }) => e().supply.setServerStatus(server_id, status, scope, asUser(r)),
    'mcp.manifest_decide': ({ server_id, sha256, verdict, reason: r }) => e().supply.decideManifest(server_id, sha256, verdict, asUser(r)),
    'mcp.diff': ({ server_id, from, to }) => e().supply.mcp.diff(server_id, from, to),
    'mcp.discover': () => e().supply.discover(),
    'mcp.rewrite': ({ file, names, reason: r }) => e().supply.rewrite(file, names ? new Set(names) : null, asUser(r)),
    'mcp.restore': ({ file, names, reason: r }) => e().supply.restore(file, names ? new Set(names) : null, asUser(r)),
    'packages.list': (q) => e().supply.packages.list({ risk: q.risk, limit: q.limit }),
    'packages.check': async ({ packages }) => e().supply.checkPackages(packages),
    'classification.list': () => e().supply.classifier.rules(),
    'classification.save': ({ reason: r, ...rule }) => e().supply.saveClassification(rule, asUser(r)),
    'classification.remove': ({ rule_id, reason: r }) => { e().supply.removeClassification(rule_id, asUser(r)); return true; },
    'classification.test': (q) => e().supply.classifyTarget(q),
    'llm.providers': () => ({ providers: e().supply.llm.providers(), endpoints: e().supply.llm.rows() }),
    'llm.save': ({ reason: r, ...row }) => { const c = asUser(r); e().audit.append({ actor: c.actor, action: 'llm.endpoint_save', category: 'policy', target: row.host_pattern, subject: row.provider, after: { status: row.status, region: row.region ?? null }, reason: c.reason ?? null }); return e().supply.llm.save(row, c.actor.id); },
    'llm.remove': ({ endpoint_id, reason: r }) => { const c = asUser(r); e().audit.append({ actor: c.actor, action: 'llm.endpoint_remove', category: 'policy', target: endpoint_id, reason: c.reason ?? null }); e().supply.llm.remove(endpoint_id); return true; },
    'llm.shadow': () => e().supply.llm.shadow(),
    'llm.shadow_dismiss': ({ host }) => { e().supply.llm.dismissShadow(host); return true; },
    'intel.status': () => ({ feeds: e().supply.intel.status(), counts: e().supply.intel.counts(), stale: e().supply.intel.staleFeeds().length }),
    'intel.indicators': (q) => e().supply.intel.list(q),
    'intel.matches': () => e().supply.intel.matches(),
    'intel.sync': () => e().supply.syncIntel(),
    'intel.import': ({ text, source, reason: r }) => e().supply.importStix(text, source, asUser(r)),
    'intel.suppress': ({ indicator_id, reason: r }) => { e().supply.suppressIndicator(indicator_id, r, asUser(r)); return true; },
    'intel.retrohunt': ({ days }) => e().supply.retrohunt(asUser(), days ?? 30),
    'identity.list': ({ agent_type }) => e().supply.identity.list(agent_type),
    'identity.exceptions': () => e().supply.identity.exceptions(),
    'identity.exception_request': ({ agent_type, binary_sha256, reason: r, days }) => { const c = asUser(r); const id = e().supply.identity.requestException(agent_type, binary_sha256 ?? null, r, c.actor.id, days); e().audit.append({ actor: c.actor, action: 'identity.exception_requested', category: 'identity', target: agent_type, reason: r }); return id; },
    'identity.exception_decide': ({ exception_id, approve }) => { const c = asUser(); e().supply.identity.decideException(exception_id, approve, c.actor.id); e().audit.append({ actor: c.actor, action: approve ? 'identity.exception_approved' : 'identity.exception_denied', category: 'identity', target: exception_id }); return true; },
    'injection.recent': (q) => e().supply.provenance(q),
    'injection.chain': ({ session_id }) => e().supply.chain(session_id),
    'injection.false_positive': ({ sha256, detectors }) => { e().supply.markFalsePositive(sha256, detectors); return true; },
    'git.hooks_status': () => e().supply.gitHooksStatus(),
    'git.hooks_install': ({ reason: r }) => e().supply.installGitHooks(`http://127.0.0.1:${e().cfg().api.port}`, e().ingestHeaderFile, asUser(r)),
    'git.hooks_remove': ({ reason: r }) => e().supply.removeGitHooks(asUser(r)),
    // WS-D: these come from a person in the app window (item 78: nothing else can withdraw consent)
    'consent.status': ({ language }) => e().gov.consent.status(language),
    'consent.give': ({ choices, language, notice_version }) => e().gov.consent.give(choices, asUser(), { language, notice_version }),
    'consent.defer': () => { e().gov.consent.defer(asUser()); return true; },
    'consent.withdraw': ({ items, comment, share_comment }) => e().gov.consent.withdraw(items, asUser(), { comment, share_comment }),
    'consent.list': (q) => ({ items: e().gov.consent.list(q) }),
    'consent.export': async () => {
      const r = await dialog.showSaveDialog(win!, { defaultPath: `cortextrace-consent-history-${new Date().toISOString().slice(0, 10)}.jsonl`, filters: [{ name: 'JSONL', extensions: ['jsonl'] }] });
      if (r.canceled || !r.filePath) return null;
      e().auditExport('consent', r.filePath, null, asUser());
      return { file: r.filePath, ...(await e().gov.consent.export(r.filePath)) };
    },
    'notice.versions': () => e().gov.noticeVersions(),
    'escalation.list': ({ status }) => ({ items: e().gov.escalations.list(status) }),
    'escalation.ack': ({ id, note }) => e().gov.escalations.acknowledge(id, asUser(), note),
    'escalation.resolve': ({ id, resolution, note, exception_expires_at }) => e().gov.escalations.resolve(id, { resolution, note, exception_expires_at }, asUser(note)),
    'backup.status': () => e().gov.backupStatus(),
    'backup.run': () => e().gov.backups.run(asUser()),
    'backup.verify': () => e().gov.backups.drill(asUser()),
    'hold.create': ({ reason: r, ...scope }) => e().gov.backups.createHold(scope, r, asUser(r)),
    'hold.release': ({ id, reason: r }) => { e().gov.backups.releaseHold(id, r, asUser(r)); return true; },
    'governance.rotate_key': ({ reason: r }) => e().gov.rotateKey(asUser(r)),
    // ---- WS-E integrations: every change is audited and weakening ones need the admin role and a reason inside the engine ----
    'sensor.status': () => e().sensor.status(),
    'sensor.commands': () => e().store.db.prepare('SELECT command_id, type, issued_by, reason, received_at, status, detail FROM sensor_commands ORDER BY received_at DESC LIMIT 100').all(),
    'rules.list': () => e().connectors.rules.list(), 'rules.detail': ({ id }) => e().connectors.rules.detail(id),
    'rules.import': ({ yaml, field_map, reason: r }) => e().connectors.importSigma(yaml, field_map, asUser(r)),
    'rules.enable': ({ id, enabled, reason: r }) => e().connectors.setRuleEnabled(id, enabled, asUser(r)),
    'rules.remove': ({ id, reason: r }) => e().connectors.removeRule(id, asUser(r)), 'coverage.attack': () => e().connectors.rules.coverage(),
    'siem.list': () => e().connectors.exports.list(), 'siem.save': ({ reason: r, ...x }) => e().connectors.saveExport(x, asUser(r)),
    'siem.remove': ({ id, reason: r }) => { e().connectors.removeExport(id, asUser(r)); return true; }, 'siem.test': ({ id }) => e().connectors.exports.test(id),
    'siem.replay': ({ id, from }) => { e().connectors.exports.replay(id, from); return true; }, 'siem.dlq': ({ id }) => e().connectors.exports.dlq(id), 'siem.retry': ({ id }) => e().connectors.exports.retryDlq(id),
    // callback_url: what to register at the provider so that its buttons and webhooks reach this device through the fleet server
    'connector.list': ({ kind }) => e().connectors.store.list(kind).map((r) => (kind === 'channel' && ['slack', 'teams', 'jira', 'servicenow'].includes(r.type) ? { ...r, callback_url: e().fleetLink?.callbackUrl(r.type, r.id) ?? null } : r)),
    'connector.save': ({ kind, reason: r, ...x }) => e().connectors.store.save(kind, x, asUser(r)),
    'connector.remove': ({ kind, id, reason: r }) => { e().connectors.store.remove(kind, id, asUser(r)); return true; },
    'connector.test': ({ kind, id }) => (kind === 'idp' ? e().connectors.identity.test(id) : kind === 'channel' ? e().connectors.notify.test(id) : kind === 'mdm' ? e().connectors.mdm.test(id) : e().connectors.mailClient(id).test()),
    'connector.sync': ({ kind, id }) => (kind === 'idp' ? e().connectors.identity.sync(id) : e().connectors.mdm.sync(id)),
    'identity.users': (q) => e().connectors.identity.users(q), 'identity.user': ({ id }) => e().connectors.identity.detail(id),
    'identity.revoke': ({ connector_id, user_id, reason: r }) => e().connectors.identity.revokeSessions(connector_id, user_id, { ...asUser(r), actor: { ...asUser(r).actor, role: 'responder' }, stepUp: true }),
    'notify.routes': () => e().connectors.notify.routes(), 'notify.route_save': ({ route, reason: r }) => e().connectors.notify.saveRoute(route as any, asUser(r)),
    'notify.route_remove': ({ id, reason: r }) => { e().connectors.notify.removeRoute(id, asUser(r)); return true; }, 'notify.deliveries': () => e().connectors.notify.deliveries(), 'notify.retry': ({ id }) => e().connectors.notify.retryDelivery(id),
    'notify.send_test': ({ id }) => e().connectors.notify.sendTest(id),
    'posture': ({ scope, days }) => { const sc = scope ?? 'tenant'; const now = Date.now(); return { current: e().connectors.posture.compute(sc), history: e().connectors.posture.history(sc, now - (days ?? 30) * 86400_000, now), groups: e().connectors.posture.groups() }; },
    'labels.list': () => e().connectors.labels.mappings(), 'labels.save': ({ reason: r, ...m }) => { e().connectors.labels.saveMapping(m, asUser(r)); return true; },
    'labels.remove': ({ source, id, reason: r }) => { e().connectors.labels.removeMapping(source, id, asUser(r)); return true; },
    'mdm.devices': () => e().connectors.mdm.devices(), 'mdm.deploy': ({ connector_id, package: p, reason: r }) => e().connectors.deployViaMdm(connector_id, p as any, { ...asUser(r), stepUp: true }),
    'deploy.packages': ({ server_url, mode, team_id, ca_sha256 }) => deployPackages({ server_url, mode: mode ?? 'managed', team_id, ca_sha256 }),
    'ai.list': (q) => e().connectors.inventory.list(q), 'ai.scan': () => e().connectors.inventory.scanDevice(), 'ai.shadow': () => e().connectors.inventory.shadow(),
    'ai.approve': ({ device_id, kind, name, approval, reason: r }) => e().connectors.inventory.setApproval(device_id, kind as any, name, approval, asUser(r)),
    workloads: () => listWorkloads(e().store.db), 'accounts.sessions': () => e().connectors.accounts.sessions(),
  };

  for (const channel of CHANNELS) {
    const fn = handlers[channel];
    if (!fn) throw new Error(`no handler for IPC channel ${channel}`);
    const schema = IPC_SCHEMAS[channel];
    ipcMain.handle(channel, async (ev: IpcMainInvokeEvent, args) => {
      if (!ev.senderFrame || !isTrustedRendererUrl(ev.senderFrame.url, __dirname, DEV_URL)) throw new Error('untrusted sender');
      const parsed = schema.safeParse(args ?? {});
      if (!parsed.success) throw new Error(`invalid arguments for ${channel}: ${parsed.error.issues.slice(0, 3).map((i) => `${i.path.join('.')} ${i.message}`).join('; ')}`);
      return fn(parsed.data);
    });
  }
}

function analytics(from: number, to: number) {
  const s = rt!.engine.store;
  const db = s.db;
  const day = 86400_000;
  const bucket = to - from > 3 * day ? day : 3600_000;
  return {
    bucket_ms: bucket,
    by_agent: s.timeseries(from, to, bucket, 'agent_type'),
    by_type: s.timeseries(from, to, bucket, 'event_type', ['command_execution', 'file_modified', 'file_created', 'file_deleted', 'file_read', 'tool_call', 'mcp_call', 'network_connection_metadata']),
    risk_trend: db.prepare(`SELECT CAST(ts/? AS INTEGER)*? bucket, dimension series, COUNT(*) n FROM detections WHERE ts BETWEEN ? AND ? AND severity>0 GROUP BY bucket, series ORDER BY bucket`).all(bucket, bucket, from, to),
    hour_of_week: s.hourOfWeek(from),
    session_durations: db.prepare(`SELECT agent_type, (COALESCE(ended_at,last_activity)-started_at) d FROM sessions WHERE started_at BETWEEN ? AND ?`).all(from, to),
    top_rules: db.prepare(`SELECT rule_id, rule_name, dimension, MAX(severity) severity, COUNT(*) n FROM detections WHERE ts BETWEEN ? AND ? GROUP BY rule_id ORDER BY n DESC LIMIT 15`).all(from, to),
    workspaces: db.prepare(`SELECT workspace key, COUNT(*) n, COUNT(DISTINCT session_id) sessions, MAX(risk_score) risk FROM events WHERE ts BETWEEN ? AND ? AND workspace IS NOT NULL GROUP BY workspace ORDER BY n DESC LIMIT 15`).all(from, to),
    agent_compare: db.prepare(`SELECT agent_type, COUNT(*) events, COUNT(DISTINCT session_id) sessions, SUM(event_type='command_execution') commands,
                               SUM(event_type IN ('file_modified','file_created','file_deleted')) file_changes, SUM(event_type='mcp_call') mcp, SUM(event_type IN ('security_detection','policy_violation')) detections, MAX(risk_score) max_risk
                               FROM events WHERE ts BETWEEN ? AND ? GROUP BY agent_type ORDER BY events DESC`).all(from, to),
    command_binaries: db.prepare(`SELECT summary key, COUNT(*) n FROM events WHERE ts BETWEEN ? AND ? AND event_type='command_execution' GROUP BY summary ORDER BY n DESC LIMIT 400`).all(from, to),
    baselines: db.prepare('SELECT * FROM baselines').all(),
  };
}

app.on('before-quit', () => { quitting = true; });
app.on('window-all-closed', () => { /* keep running in the tray; quit from the tray menu */ });
app.on('activate', () => showWindow());
let stopped = false;
app.on('will-quit', (ev) => {
  if (stopped || !rt) return;
  ev.preventDefault();
  stopped = true;
  // Bounded shutdown: never hang on quit. SQLite (WAL) keeps committed data even if we exit before stop() finishes.
  const e2eDir = process.env.CORTEXTRACE_E2E_DIR;
  const step = (m: string) => { if (e2eDir) { try { appendFileSync(join(e2eDir, 'progress.log'), `${new Date().toISOString()} quit: ${m}\n`); } catch { /* diagnostics only */ } } };
  step('stopping');
  const bound = setTimeout(() => { step('stop exceeded 15 s, exiting'); rt?.engine.log.warn('runtime', 'shutdown exceeded 15 s'); app.exit(0); }, 15_000);
  void rt.stop(step).finally(() => {
    clearTimeout(bound);
    step('exit');
    for (const n of liveNotifications) n.close();
    liveNotifications.clear();
    app.exit(0);
  });
});
