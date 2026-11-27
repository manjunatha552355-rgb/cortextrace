import { app, BrowserWindow, Tray, Menu, Notification, ipcMain, dialog, shell, nativeImage, nativeTheme, session, type IpcMainInvokeEvent } from 'electron';
import { join } from 'node:path';
import { writeFileSync, appendFileSync, readFileSync, statSync } from 'node:fs';
import { startRuntime, type Runtime } from '../runtime.ts';
import type { StreamBatch } from '../core/engine.ts';
import { RULES } from '../detection/rules.ts';
import { DEFAULT_POLICIES } from '../detection/policy.ts';
import { z } from 'zod';
import { userInfo } from 'node:os';
import { SEVERITIES, EVENT_TYPES, SOURCES, AUDIT_CATEGORIES } from '../core/schema.ts';
import type { ChangeContext } from '../core/config.ts';
import { CHANNELS, type Channel } from './channels.ts';
import { VERDICTS, type Approval } from '../gate/approvals.ts';
import { actionHash } from '../gate/action.ts';
import { isTrustedRendererUrl } from './trust.ts';
import { CANARY_KINDS } from '../detection/canary.ts';
import { PROFILES } from '../sandbox/sandbox.ts';

const DEV_URL = process.env.CORTEXTRACE_DEV_URL;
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

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => showWindow());
  app.whenReady().then(boot).catch((e) => {
    dialog.showErrorBox('Cortextrace failed to start', String(e?.stack ?? e));
    app.exit(1);
  });
}

async function boot() {
  const dataDir = process.env.CORTEXTRACE_HOME ?? app.getPath('userData');
  rt = await startRuntime({
    dataDir,
    // Tests and e2e point agent config discovery and hook installs at a throwaway home, never the real one.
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
  applyLoginItem();
  rt.engine.config.onChange(() => { applyLoginItem(); updateTray(); });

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

  const startHidden = process.argv.includes('--hidden');
  if (!startHidden) createWindow();
  for (const err of rt.errors) rt.engine.log.warn('startup', err);
}

function createWindow() {
  win = new BrowserWindow({
    width: 1440, height: 900, minWidth: 1024, minHeight: 640,
    title: 'Cortextrace',
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#111110' : '#f7f7f5',
    titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : 'default',
    autoHideMenuBar: true,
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
  // Packaged builds require a second explicit opt-in so a stray env var cannot trigger screenshot capture.
  if (process.env.CORTEXTRACE_E2E_DIR && (!app.isPackaged || process.env.CORTEXTRACE_ALLOW_E2E_IN_PACKAGED === '1')) runE2E(win, process.env.CORTEXTRACE_E2E_DIR).catch((e) => { console.error('e2e run failed:', e); app.exit(1); });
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
  await new Promise<void>((r) => w.webContents.once('did-finish-load', () => r()));
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
  // Screenshot capture only: Chromium's compositor occasionally fails with UnknownVizError (locked screen, GPU hiccup),
  // or never settles. Each attempt is capped at 15 s; up to 2 retries, each logged. Assertions are never retried.
  const shot = async (name: string) => {
    for (let attempt = 0; ; attempt++) {
      try {
        const img = await Promise.race([w.webContents.capturePage(), wait(15_000).then(() => { throw new Error('UnknownVizError: capturePage did not settle within 15 s'); })]);
        writeFileSync(join(outDir, `${name}.png`), (img as Electron.NativeImage).toPNG());
        return;
      } catch (e) {
        if (attempt >= 2 || !/UnknownVizError/.test(String((e as Error)?.message ?? e))) throw e;
        console.warn(`e2e: screenshot ${name} failed (${String((e as Error)?.message ?? e).slice(0, 80)}), retry ${attempt + 1} of 2`);
        progress(`screenshot ${name} retry ${attempt + 1}`);
        await wait(500);
      }
    }
  };
  const pages = (process.env.CORTEXTRACE_E2E_PAGES ?? 'overview,live,threats,timeline,agents,sessions,graph,processes,commands,files,tools,network,mcp,policies,analytics,health,audit,approvals,decisions,gate-policies,network-control,canaries,sandbox,usage,behaviour,browser,updates,settings').split(',');
  await wait(2500);
  await shot('00-onboarding');
  rt!.engine.config.update({ ui: { onboarded: true } });
  w.webContents.reload();
  await new Promise<void>((r) => w.webContents.once('did-finish-load', () => r()));
  await wait(1500);
  const results: { page: string; text: number; title: string; sidebar: boolean }[] = [];
  for (const [i, p] of pages.entries()) {
    await w.webContents.executeJavaScript(`location.hash = '#/${p}'`);
    await wait(Number(process.env.CORTEXTRACE_E2E_WAIT ?? 2500));
    const probe = await w.webContents.executeJavaScript('({ text: document.querySelector("main.content")?.innerText.length ?? 0, title: document.querySelector(".topbar h1")?.innerText ?? "", sidebar: !!document.querySelector("nav.sidebar") })');
    results.push({ page: p, ...probe });
    await shot(`${String(i + 1).padStart(2, '0')}-${p}`);
    progress(`page ${p}`);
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
  await w.webContents.executeJavaScript(`location.hash = '#/approvals'`);
  await wait(800);
  const gate: { verdict: string; decision: string; decided_by: string; modal: boolean }[] = [];
  const typeReason = `(() => { const t = document.querySelector('[data-testid=gate-modal] [data-testid=gate-reason]'); if (!t) return false; Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(t, 'e2e reason'); t.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`;
  for (const [verdict, testid] of [['allow_once', 'gate-allow-once'], ['allow_always', 'gate-allow-always'], ['deny', 'gate-deny'], ['deny_kill', 'gate-deny-kill']] as const) {
    const held = engine.decideAction({ kind: 'command', target: `git push --force origin e2e-${verdict}`, agent_type: 'sdk-agent', session_id: verdict === 'deny_kill' ? 'e2e-kill' : 'e2e-gate' });
    let modal = false;
    // wait for the modal showing THIS action (every modal has the same buttons; the previous one may still be on screen)
    for (let i = 0; i < 40 && !modal; i++) { await wait(100); modal = await w.webContents.executeJavaScript(`(document.querySelector('[data-testid=gate-modal] [data-testid=gate-target]')?.textContent ?? '').endsWith('e2e-${verdict}') && !!document.querySelector('[data-testid=gate-modal] [data-testid=${testid}]')`); }
    if (modal) {
      if (verdict === 'allow_once') await shot('98-gate-modal');
      await w.webContents.executeJavaScript(typeReason);
      await wait(100);
      await w.webContents.executeJavaScript(`document.querySelector('[data-testid=gate-modal] [data-testid=${testid}]').click()`);
    }
    const r = await Promise.race([held, wait(10_000).then(() => ({ decision: 'timeout', decided_by: 'e2e' }))]) as { decision: string; decided_by: string };
    gate.push({ verdict, decision: r.decision, decided_by: r.decided_by, modal });
    progress(`gate ${verdict}: modal=${modal} decision=${r.decision}`);
  }
  const killed = engine.store.getSession('e2e-kill')?.status === 'killed';
  writeFileSync(join(outDir, 'report.json'), JSON.stringify({ errors, results, gate, killed }, null, 2));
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

function applyLoginItem() {
  if (!rt || process.platform === 'linux') return; // Linux autostart is handled by the .desktop file documented in docs/INSTALL.md
  const want = rt.engine.cfg().ui.start_on_login;
  if (app.getLoginItemSettings().openAtLogin !== want) app.setLoginItemSettings({ openAtLogin: want, args: ['--hidden'] });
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

const IPC_SCHEMAS: Record<Channel, z.ZodType> = {
  overview: range, analytics: range,
  events: eventQueryArgs, 'events.count': eventQueryArgs,
  event: z.object({ id: s }),
  agents: none, processes: none, system: none, rules: none, 'config.get': none, integrations: none,
  'maintenance.integrity': none, 'maintenance.retention': none, 'maintenance.rediscover': none,
  'export.diagnostics': none, 'open.dataDir': none, 'app.quit': none, 'security.status': none, 'audit.verify': none, 'audit.export': none,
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
  'policy.list': none,
  'policy.get': z.object({ policy_id: s, version: z.number().int().positive().optional() }),
  'policy.versions': z.object({ policy_id: s }),
  'policy.lint': z.object({ yaml: z.string().max(256 * 1024) }),
  'policy.save': z.object({ yaml: z.string().min(1).max(256 * 1024), comment: z.string().min(1).max(2000), reason }),
  'policy.test': z.object({ yaml: z.string().max(256 * 1024), action: z.record(z.string(), z.unknown()).optional(), event_id: s.optional() }),
  'policy.promote': z.object({ policy_id: s }),
  'policy.rollback': z.object({ policy_id: s, version: z.number().int().positive(), comment: z.string().min(1).max(2000), reason }),
  'policy.remove': z.object({ policy_id: s, reason }),
  'policy.dryrun': z.object({ policy_id: s, days: z.number().int().min(1).max(30).optional() }),
  'session.kill': z.object({ session_id: s, reason: z.string().min(1).max(2000), confirm: z.literal(true) }),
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
    'config.get': () => ({ config: e().cfg(), error: e().config.lastError, data_dir: app.getPath('userData'), api_port: rt!.api ? e().cfg().api.port : null, otlp_port: rt!.otlp ? e().cfg().monitoring.otlp.port : null, startup_errors: rt!.errors, version: app.getVersion(), platform: process.platform, device_id: e().deviceId }),
    'config.update': ({ patch, reason: r }) => e().config.update(patch, asUser(r)),
    integrations: () => e().integrations(),
    'integration.set': ({ adapter_id, integration_id, install, reason: r }) => e().installIntegration(adapter_id, integration_id, install, asUser(r)),
    'maintenance.integrity': () => e().integrity(),
    'maintenance.retention': () => { e().retention(); return e().store.stats(); },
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
    'gate.similar': ({ approval_id }) => {
      const a = e().gate.approvals.get(approval_id);
      return a ? e().gate.similar(actionHash(a.request)) : [];
    },
    // ---- gate policies (item 2) ----
    'policy.list': () => ({ policies: e().policies.list(), integrity: e().policies.integrityProblems, dir: e().cfg().policy.dir ?? join(e().dataDir, 'policies') }),
    'policy.get': ({ policy_id, version }) => e().policies.version(policy_id, version),
    'policy.versions': ({ policy_id }) => e().policies.versions(policy_id),
    'policy.lint': ({ yaml }) => e().lintPolicies(yaml),
    'policy.save': ({ yaml, comment, reason: r }) => e().savePolicies(yaml, comment, asUser(r)),
    'policy.test': ({ yaml, action, event_id }) => e().testPolicies(yaml, { action: action as any, event_id }),
    'policy.promote': ({ policy_id }) => e().promotePolicy(policy_id, asUser()),
    'policy.rollback': ({ policy_id, version, comment, reason: r }) => e().rollbackPolicy(policy_id, version, comment, asUser(r)),
    'policy.remove': ({ policy_id, reason: r }) => { e().removePolicy(policy_id, asUser(r)); return true; },
    'policy.dryrun': ({ policy_id, days }) => e().dryRunReport(policy_id, days ?? 7),
    // ---- kill switch (item 4): reason and explicit confirmation required ----
    'session.kill': ({ session_id, reason: r }) => e().killSession(session_id, asUser(r)),
    // ---- egress (item 15) ----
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
