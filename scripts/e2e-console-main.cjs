// Electron main process of the web console e2e (started by scripts/e2e-console.mjs, never by users).
// Opens the console served by an in-process fleet server, walks every screen for several roles, themes and widths,
// drives the main flows (device actions, approvals, audit verification, enrolment, policies, tenant switch), and writes
// report.json: renderer errors, per-screen checks, in-page accessibility and contrast problems, and flow results.
const { app, BrowserWindow, session } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const { pageAudit, ratio } = require('./console-a11y.cjs');
// pageAudit runs inside the page, where module scope is not visible: ship `ratio` with it
const auditExpr = (opts) => `(() => { const ratio = ${ratio.toString()}; return (${pageAudit.toString()})(${JSON.stringify(opts || {})}); })()`;

app.on('window-all-closed', () => { /* runs open and close windows one after another; the script ends the app itself */ });
app.commandLine.appendSwitch('ignore-certificate-errors'); // the server uses its internal CA; test only
if (process.platform === 'linux') app.commandLine.appendSwitch('disable-gpu');
// Same root cause as the desktop e2e (src/main/main.ts): Windows native occlusion tracking marks a covered window, or one on an
// idle or locked screen, as hidden, Chromium stops producing frames and capturePage fails with UnknownVizError ("never painted").
app.commandLine.appendSwitch('disable-features', 'CalculateNativeWinOcclusion');
const plan = JSON.parse(fs.readFileSync(process.env.CT_CONSOLE_PLAN, 'utf8'));
const report = { errors: [], screens: [], flows: [], runs: [] };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let shot = 0;

const HELPERS = `window.__t = {
  q: (s, r) => (r || document).querySelector(s),
  all: (s, r) => [...(r || document).querySelectorAll(s)],
  btn: (text, r) => [...(r || document).querySelectorAll('button, a.btn, summary')].find((b) => (b.textContent || '').trim() === text || b.getAttribute('aria-label') === text),
  set: (el, v) => { const p = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype; Object.getOwnPropertyDescriptor(p, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); },
  field: (label, r) => { const l = [...(r || document).querySelectorAll('label')].find((x) => x.textContent.trim().startsWith(label)); return l ? (l.control || document.getElementById(l.htmlFor)) : null; },
  text: (s) => { const e = document.querySelector(s); return e ? e.innerText : ''; },
  key: (k) => { window.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true })); },
}; 0;`;

function allowed(run, message, source) {
  const m = /Failed to load resource: the server responded with a status of (\d+)/.exec(message);
  if (!m) return false;
  return (run.allowFailures || []).some((a) => String(a.status) === m[1] && new RegExp(a.path).test(source || ''));
}

async function openRun(run) {
  const ses = session.fromPartition(`e2e-${run.name}`);
  // a frameless window with a content size lets the page see a real 375 px viewport (device emulation crashes a hidden window)
  const win = new BrowserWindow({ show: false, frame: false, enableLargerThanScreen: true, useContentSize: true, minWidth: 0, minHeight: 0, width: run.width || 1280, height: run.height || 800, webPreferences: { session: ses, ...(run.freeze ? { preload: path.join(__dirname, 'e2e-console-freeze.cjs'), additionalArguments: [`--ct-fixed-now=${run.freeze}`] } : {}), sandbox: true, contextIsolation: true, nodeIntegration: false, backgroundThrottling: false } });
  const wc = win.webContents;
  const onConsole = (...a) => {
    const d = a[0] && a[0].message !== undefined ? a[0] : { level: a[1], message: a[2], sourceId: a[4] };
    const level = typeof d.level === 'number' ? ['debug', 'info', 'warning', 'error'][d.level] ?? 'info' : d.level;
    if ((level === 'error' || level === 'warning') && !allowed(run, d.message, d.sourceId)) report.errors.push(`[${run.name}] ${level}: ${String(d.message).slice(0, 300)} (${d.sourceId || ''})`);
  };
  wc.on('console-message', onConsole);
  wc.on('render-process-gone', (_e, d) => report.errors.push(`[${run.name}] renderer gone: ${d.reason}`));
  wc.on('did-fail-load', (_e, code, desc, url) => { if (code !== -3) report.errors.push(`[${run.name}] load failed ${code} ${desc} ${url}`); });
  return { win, wc };
}

const js = (wc, code) => wc.executeJavaScript(code, true);
async function waitFor(wc, expr, ms = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { try { if (await js(wc, `Boolean(${expr})`)) return true; } catch { /* page navigating */ } await sleep(100); }
  return false;
}
async function settle(wc) {
  const quiet = `(() => { const m = document.getElementById('main') || document.querySelector('main'); return !!m && !document.querySelector('[aria-busy="true"]') && m.innerText.trim().length > 0; })()`;
  if (!(await waitFor(wc, quiet, 25000))) return false;
  await sleep(300);
  const ok = await waitFor(wc, quiet, 10000);
  await js(wc, HELPERS);
  return ok;
}
async function go(wc, route) {
  await wc.loadURL(`${plan.base}/console${route === '/' ? '/' : route}`);
  return settle(wc);
}
async function snap(wc, name) {
  try { await wc.capturePage(); wc.invalidate(); await sleep(400); const img = await wc.capturePage(); // the first capture of a hidden window returns the frame before
    fs.writeFileSync(path.join(plan.out, `${String(++shot).padStart(3, '0')}-${name.replace(/[^a-z0-9]+/gi, '-')}.png`), img.toPNG()); } catch { /* hidden window capture is best effort */ }
}
const check = (name, ok, detail = '') => report.flows.push({ name, ok: !!ok, detail: ok ? '' : String(detail).slice(0, 1500) });

async function audit(run, wc, route, expect, label) {
  const settled = await go(wc, route);
  const a = await js(wc, auditExpr(run.audit));
  const text = await js(wc, `document.getElementById('main').innerText`);
  const okText = !expect || new RegExp(expect, 'i').test(text);
  await snap(wc, `${run.name}-${label || route}`);
  report.screens.push({ run: run.name, route, settled, textLength: a.text, h1: a.title, expectOk: okText, expect, problems: a.problems });
  if (!okText) report.errors.push(`[${run.name}] ${route}: expected text /${expect}/ not found; saw: ${text.replace(/\s+/g, ' ').slice(0, 200)}`);
  return text;
}

async function modalOpen(wc) { return waitFor(wc, `document.querySelector('[role=dialog]')`, 5000); }
const modalBtn = (text) => `__t.btn(${JSON.stringify(text)}, document.querySelector('.modal'))`;

// ---------------------------------------------------------------- runs
async function ownerRun() {
  const run = { name: 'owner', allowFailures: plan.owner.allow };
  const { win, wc } = await openRun(run);
  await wc.loadURL(`${plan.base}/console/#token=${plan.owner.token}`);
  check('signed in from the token fragment, which is removed from the address bar', (await settle(wc)) && !(await js(wc, 'location.hash')), await js(wc, 'location.href'));
  check('the token is kept in sessionStorage only', await js(wc, `sessionStorage.getItem('ct_console_token') === ${JSON.stringify(plan.owner.token)} && !localStorage.getItem('ct_console_token') && document.cookie === ''`));
  for (const r of plan.owner.routes) await audit(run, wc, r.path, r.expect, r.label);

  // layout: sidebar, top bar with tenant switcher, search and bell
  await go(wc, '/');
  check('layout has a sidebar nav, tenant switcher, search, bell and user menu', await js(wc, `!!document.querySelector('nav.sidebar') && !!document.querySelector('.tenant select') && !!document.querySelector('.gsearch input') && !!document.querySelector('summary[aria-label^="Notifications"]') && !!document.querySelector('summary[aria-label^="Account menu"]')`));
  check('home shows the posture score and the not-available trend note', await js(wc, `/Posture score/.test(document.getElementById('main').innerText) && !!document.querySelector('.ring[role=img]') && /no posture history/.test(document.getElementById('main').innerText)`));
  check('home tiles show the severity labels with text (not colour alone)', await js(wc, `__t.all('.sev-tile .sev-label').length === 5 && __t.all('.sev-tile .sev-label svg').length === 5`));

  // escalations, backups and legal holds are served now (WSC-32): the seeded server has no escalation or hold (empty states) and one server backup, drilled
  for (const [route, what] of [['/escalations', 'Nothing escalated'], ['/backups', 'audit_anchors'], ['/backups', 'No legal holds']]) {
    const t = await go(wc, route).then(() => js(wc, `document.getElementById('main').innerText`));
    check(`${route} shows ${what}`, t.includes(what) && !/Not available on this server yet/.test(t), t.slice(0, 200));
  }
  // consent records are served now (WSC-30): the seeded server has none, so the empty state shows
  check('consent shows its empty state, not a not-available notice', /No consent records/.test(await go(wc, '/consent').then(() => js(wc, `document.getElementById('main').innerText`))));

  // the device's own audit log (items 28, 81)
  await go(wc, `/devices/${plan.device.id}?tab=audit`);
  await js(wc, `__t.btn('Verify chain').click()`);
  check('the copy of the device audit log is listed and verifies', await waitFor(wc, `/Chain verified: 2 entries/.test(document.getElementById('main').innerText) && /e2e\\.device_entry/.test(document.getElementById('main').innerText)`, 15000), await js(wc, `document.getElementById('main').innerText`));

  // incidents (item 57): list, page, note, status with a note, isolate with the device name, split
  await go(wc, '/alerts?tab=incidents');
  await js(wc, `document.querySelector('.datalist tbody .link-btn').click()`);
  check('an incident opens from the list', await waitFor(wc, `location.pathname === '/console/alerts/incidents/${plan.incidentId}' && /What to do next/.test(document.getElementById('main').innerText)`, 15000), await js(wc, 'location.pathname'));
  check('the incident page shows the attack chain', await waitFor(wc, `document.querySelectorAll('.chain-node').length > 0`));
  await js(wc, `__t.set(__t.field('Note'), 'e2e: looking at this'); __t.btn('Add note').click()`);
  check('a note is stored with its author', await waitFor(wc, `/u_owner/.test(__t.text('.inc-log')) && /looking at this/.test(__t.text('.inc-log'))`, 15000));
  await js(wc, `__t.btn('Change status').click()`);
  await modalOpen(wc);
  check('a status change needs a note', await js(wc, `${modalBtn('Save')}.disabled`));
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: assigned'); ${modalBtn('Save')}.click()`);
  check('the status changes and the incident is acknowledged', await waitFor(wc, `/Investigating/.test(__t.text('.kv')) && /In time/.test(__t.text('.kv'))`, 15000), await js(wc, `__t.text('.kv')`));
  await waitFor(wc, `__t.btn('Isolate device')`);
  await js(wc, `__t.btn('Isolate device').click()`);
  await modalOpen(wc);
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: contain')`);
  check('isolating from an incident needs the device name', await js(wc, `${modalBtn('Isolate device')}.disabled`));
  await js(wc, `__t.set(__t.field('Type'), ${JSON.stringify(plan.device.hostname)}); ${modalBtn('Isolate device')}.click()`);
  check('the response action is sent and logged', await waitFor(wc, `/The command was sent/.test(document.getElementById('main').innerText) && /Isolate device/.test(__t.text('.inc-log'))`, 15000), await js(wc, `document.querySelector('.modal') ? document.querySelector('.modal').innerText : __t.text('.inc-log')`));
  await go(wc, `/alerts/incidents/${plan.incidentId}?view=timeline`);
  await js(wc, `document.querySelector('.inc-alert input').click()`);
  await waitFor(wc, `!__t.btn('Move to a new incident').disabled`);
  await js(wc, `__t.btn('Move to a new incident').click()`);
  await modalOpen(wc);
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: unrelated'); ${modalBtn('Move to a new incident')}.click()`);
  check('a split opens the new incident', await waitFor(wc, `/^\\/console\\/alerts\\/incidents\\/inc_/.test(location.pathname) && location.pathname !== '/console/alerts/incidents/${plan.incidentId}'`, 15000), await js(wc, 'location.pathname'));

  // events: filters, pagination, detail drawer
  await go(wc, '/events');
  check('events list is paged by cursor with a Load more button', await js(wc, `!!__t.btn('Load more') && /rows loaded|loaded/.test(document.querySelector('.list-foot').innerText)`), await js(wc, `document.querySelector('.list-foot') && document.querySelector('.list-foot').innerText`));
  await js(wc, `__t.btn('Load more').click()`);
  check('Load more appends the next page', await waitFor(wc, `/All \\d+ rows loaded/.test(document.querySelector('.list-foot').innerText)`));
  const rows = await js(wc, `document.querySelectorAll('.datalist tbody tr').length`);
  check('events list shows every seeded event after paging', rows >= plan.events, `rows=${rows} want>=${plan.events}`);
  await js(wc, `__t.set(document.querySelector('.datalist .search input'), 'curl evil')`);
  check('list search narrows the rows', await waitFor(wc, `document.querySelectorAll('.datalist tbody tr').length > 0 && document.querySelectorAll('.datalist tbody tr').length < ${rows}`));
  await js(wc, `__t.set(document.querySelector('.datalist .search input'), '')`);
  await js(wc, `__t.all('.th-btn').find((b) => b.textContent.trim().startsWith('Risk')).click()`);
  check('column header sorts (aria-sort set)', await waitFor(wc, `document.querySelector('th[aria-sort=ascending]')`));
  await js(wc, `document.querySelector('.datalist tbody .link-btn').click()`);
  check('row opens the three-line event drawer', await waitFor(wc, `document.querySelector('.drawer') && /What happened/.test(document.querySelector('.drawer').innerText) && /Why it is risky/.test(document.querySelector('.drawer').innerText) && /What to do next/.test(document.querySelector('.drawer').innerText)`));
  check('the drawer holds the keyboard focus and lies above its scrim', await js(wc, `(() => { const d = document.querySelector('.drawer'), r = __t.btn('Close', d).getBoundingClientRect(); return d.contains(document.activeElement) && d.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)); })()`));
  await audit(run, wc, '/events?id=' + plan.firstEventId, 'What happened', 'event-drawer');

  // item 53: the filters are the page URL. A deep link restores them all, typing rewrites the URL (replaceState, no history entry), and a reload keeps them.
  await go(wc, '/events?range=7d&sev=HIGH&agent=claude-code&user=u_dev&type=gate_decision&q=curl&events.q=evil&events.sort=risk.desc');
  const fieldVals = `JSON.stringify(['Time range', 'Minimum severity', 'Agent', 'User ID', 'Event type', 'Search text'].map((l) => __t.field(l) && __t.field(l).value))`;
  check('events deep link restores range, severity, agent, user, type and text into the filter bar', await waitFor(wc, `${fieldVals} === JSON.stringify(['7d', 'HIGH', 'claude-code', 'u_dev', 'gate_decision', 'curl'])`, 10000), await js(wc, fieldVals));
  await go(wc, '/events?range=7d&sev=HIGH&agent=claude-code&user=u_dev&type=gate_decision&events.q=evil&events.sort=risk.desc');
  check('events deep link applies the filters to the rows and restores the column sort', await waitFor(wc, `document.querySelectorAll('.datalist tbody tr').length >= 1 && /curl evil/.test(document.querySelector('.datalist tbody').innerText) && document.querySelector('th[aria-sort=descending]')`, 15000), await js(wc, `document.querySelectorAll('.datalist tbody tr').length + ' rows; ' + document.getElementById('main').innerText.slice(0, 200)`));
  const histLen = await js(wc, 'history.length');
  await js(wc, `__t.set(__t.field('Agent'), 'codex')`);
  check('changing a filter rewrites the URL without adding a history entry', await waitFor(wc, `new URLSearchParams(location.search).get('agent') === 'codex' && new URLSearchParams(location.search).get('sev') === 'HIGH' && history.length === ${histLen}`, 5000), await js(wc, 'location.search'));
  await js(wc, `__t.set(__t.field('Agent'), '')`);
  check('clearing a filter removes it from the URL and keeps the others', await waitFor(wc, `!new URLSearchParams(location.search).has('agent') && new URLSearchParams(location.search).get('events.q') === 'evil'`, 5000), await js(wc, 'location.search'));
  await wc.reload();
  await settle(wc);
  check('a reload keeps the filters (the URL is the state)', await waitFor(wc, `__t.field('Minimum severity').value === 'HIGH' && document.querySelector('.datalist .search input').value === 'evil'`, 10000));
  await go(wc, '/devices?devices.q=alpha&status=active');
  check('a list screen restores its search and its server-side filter from the URL', await waitFor(wc, `document.querySelector('.datalist .search input').value === 'alpha' && [...document.querySelectorAll('.toolbar select')].some((s) => s.value === 'active')`, 10000));

  // device actions with impact dialog, mandatory reason, typed confirmation
  await go(wc, `/devices/${plan.device.id}`);
  await js(wc, `__t.btn('Isolate').click()`);
  check('isolate opens a dialog stating the impact', await modalOpen(wc) && await js(wc, `/What this will do/.test(document.querySelector('.modal').innerText) && /network traffic/.test(document.querySelector('.modal').innerText)`));
  const confirmDisabled = `${modalBtn('Isolate')}.disabled`;
  check('confirm is disabled without a reason and typed name', await js(wc, confirmDisabled));
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: suspected compromise')`);
  check('a reason alone does not enable a critical action', await js(wc, confirmDisabled));
  await js(wc, `__t.set(__t.field('Type'), 'wrong-name')`);
  check('a wrong device name keeps confirm disabled', await js(wc, confirmDisabled));
  await js(wc, `__t.set(__t.field('Type'), ${JSON.stringify(plan.device.hostname)})`);
  check('reason plus the exact device name enables confirm', !(await js(wc, confirmDisabled)));
  await js(wc, `${modalBtn('Isolate')}.click()`);
  check('isolate is accepted by the fleet server', await waitFor(wc, `/The command was accepted/.test(document.getElementById('main').innerText)`, 15000), await js(wc, `document.querySelector('.modal') ? document.querySelector('.modal').innerText : document.getElementById('main').innerText`));
  await js(wc, `__t.btn('Lock').click()`);
  await modalOpen(wc);
  check('lock needs a reason but no typed name', await js(wc, `${modalBtn('Lock')}.disabled && !__t.field('Type')`));
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: lost laptop'); __t.set(__t.field('Message shown'), 'Call IT')`);
  await js(wc, `${modalBtn('Lock')}.click()`);
  check('lock is accepted', await waitFor(wc, `!document.querySelector('.modal')`, 15000));
  await js(wc, `__t.btn('Issue uninstall token').click()`);
  await modalOpen(wc);
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: retire device'); ${modalBtn('Issue uninstall token')}.click()`);
  check('uninstall token is shown once', await waitFor(wc, `/^ctu_/.test((document.querySelector('[data-testid=uninstall-token]') || {}).textContent || '')`, 15000));
  await js(wc, `__t.btn('Close', document.querySelector('.modal')).click()`);
  await js(wc, `__t.btn('Wipe').click()`);
  await modalOpen(wc);
  check('wipe stops at the second-approver warning and needs the typed name', await js(wc, `/second approver/.test(document.querySelector('.modal').innerText) && ${modalBtn('Wipe')}.disabled`));
  await js(wc, `__t.btn('Cancel', document.querySelector('.modal')).click()`);
  for (const tab of ['overview', 'activity', 'risk', 'policies', 'history', 'audit']) {
    await go(wc, `/devices/${plan.device.id}?tab=${tab}`);
    check(`device tab ${tab} renders and is selected`, await js(wc, `document.querySelector('[role=tab][aria-selected=true]').id === 'tab-${tab}' && document.querySelector('[role=tabpanel]').innerText.length > 0`));
  }
  await go(wc, `/devices/${plan.device.id}?tab=history`);
  check('history tab lists the commands just issued', await waitFor(wc, `/command\./.test(document.getElementById('main').innerText)`), await js(wc, `document.querySelector('.datalist').innerText.split(String.fromCharCode(10)).join(' | ').slice(0, 1200)`));

  // approvals on desktop
  await go(wc, '/approvals');
  const cards = await js(wc, `document.querySelectorAll('.acard').length`);
  check('approvals inbox lists the pending cards, most urgent first', cards >= 3 && await js(wc, `__t.all('.acard')[0].innerText.includes('Critical')`), `cards=${cards}`);
  const first = await js(wc, `__t.all('.acard')[0].getAttribute('aria-current')`);
  await js(wc, `__t.key('j')`);
  check('J moves the selection', await waitFor(wc, `__t.all('.acard')[1].getAttribute('aria-current') === 'true'`), first);
  await js(wc, `__t.key('k')`);
  await js(wc, `__t.key('a')`);
  check('A opens the approve dialog; a CRITICAL approval needs a reason', await modalOpen(wc) && await js(wc, `${modalBtn('Approve')}.disabled`));
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: verified with the requester')`);
  await js(wc, `${modalBtn('Approve')}.click()`);
  check('approve goes through and the card leaves the inbox', await waitFor(wc, `/Approved\\. The agent continues/.test(document.getElementById('main').innerText) && document.querySelectorAll('.acard').length === ${cards - 1}`, 15000));
  await js(wc, `__t.key('d')`);
  await modalOpen(wc);
  check('deny needs a reason', await js(wc, `${modalBtn('Deny')}.disabled`));
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: not expected'); ${modalBtn('Deny')}.click()`);
  check('deny goes through', await waitFor(wc, `/Denied\\./.test(document.getElementById('main').innerText)`, 15000));
  await js(wc, `__t.key('i')`);
  await modalOpen(wc);
  await js(wc, `__t.set(__t.field('Your question'), 'e2e: why is this needed?'); ${modalBtn('Ask for info')}.click()`);
  check('ask for info goes through', await waitFor(wc, `/Question sent/.test(document.getElementById('main').innerText)`, 15000));

  // audit chain verification
  await go(wc, '/audit');
  await js(wc, `__t.btn('Verify chain').click()`);
  check('audit chain verification reports the chain as verified', await waitFor(wc, `/Chain verified/.test(__t.text('[data-testid=chain-status]'))`, 20000), await js(wc, `__t.text('[data-testid=chain-status]')`));
  check('audit list shows the entries of the actions above', await js(wc, `document.querySelectorAll('.datalist tbody tr').length > 3`));

  // enrolment token creation
  await go(wc, '/enrolment');
  await js(wc, `__t.btn('New enrolment token').click()`);
  await modalOpen(wc);
  await js(wc, `${modalBtn('Create')}.click()`);
  check('enrolment token is created and shown once', await waitFor(wc, `((document.querySelector('[data-testid=enrol-token]') || {}).textContent || '').length >= 32`, 15000));


  // endpoint sensor flows (items 62 to 75): each write needs a reason, the dangerous ones the typed name, and the server must accept it
  const tick = (label) => `[...document.querySelectorAll('.modal label')].find((l) => l.textContent.includes(${JSON.stringify(label)})).querySelector('input').click()`;
  await go(wc, '/hunt');
  await js(wc, `__t.set(__t.field('Indicator'), 'curl'); __t.btn('Run hunt').click()`);
  check('hunt returns the matching endpoint events with the device', await waitFor(wc, `/matches on 1 devices/.test(document.getElementById('main').innerText) && document.querySelectorAll('.datalist tbody tr').length >= 2`, 15000), await js(wc, `document.getElementById('main').innerText.slice(0, 300)`));
  await go(wc, '/quarantine');
  await js(wc, `__t.btn('Restore').click()`);
  await modalOpen(wc);
  check('quarantine restore stays disabled without the reason and the device name', await js(wc, `${modalBtn('Restore')}.disabled`));
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: reviewed, false positive'); __t.set(__t.field('Type'), 'alpha-laptop')`);
  await js(wc, `${modalBtn('Restore')}.click()`);
  check('quarantine restore is accepted and shown as pending', await waitFor(wc, `/restore command was accepted/.test(document.getElementById('main').innerText) && /Restore pending/.test(document.getElementById('main').innerText)`, 15000));
  await go(wc, '/extensions');
  await js(wc, `__t.btn('Block').click()`);
  await modalOpen(wc);
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: reads every page'); __t.set(__t.field('Type'), 'abcdef'); ${modalBtn('Block')}.click()`);
  check('blocking an extension is saved and shown', await waitFor(wc, `/decision was saved/.test(document.getElementById('main').innerText) && /Blocked/.test(document.querySelector('.datalist').innerText)`, 15000));
  await go(wc, '/applications');
  await js(wc, `__t.btn('New application rule').click()`);
  await modalOpen(wc);
  await js(wc, `__t.set(__t.field('Value'), ${JSON.stringify('a'.repeat(64))}); __t.set(__t.field('Reason'), 'e2e: audit the tool'); ${modalBtn('Save')}.click()`);
  check('an application rule is saved', await waitFor(wc, `/The rule was saved/.test(document.getElementById('main').innerText) && document.querySelectorAll('.datalist tbody tr').length === 1`, 15000));
  await go(wc, '/privileged');
  await js(wc, `__t.btn('Change').click()`);
  await modalOpen(wc);
  await js(wc, `${tick('Turn privileged mode on')}`);
  await js(wc, `${tick('Endpoint detection and response')}; __t.set(__t.field('Consent notice version'), 'n2')`);
  check('privileged mode needs the reason and the group name typed', await js(wc, `${modalBtn('Save and turn on')}.disabled`));
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: roll out EDR to engineering'); __t.set(__t.field('Type'), 'eng'); ${modalBtn('Save and turn on')}.click()`);
  check('privileged mode is saved and says a bundle must follow', await waitFor(wc, `/Build and roll out a bundle/.test(document.getElementById('main').innerText) && /On/.test(document.querySelector('.card').innerText)`, 15000), await js(wc, `document.querySelector('.modal') ? document.querySelector('.modal').innerText.slice(0, 400) : document.getElementById('main').innerText.slice(0, 300)`));
  await go(wc, `/devices/${plan.device.id}?tab=processes`);
  check('the process tab shows the tree built from endpoint events', await waitFor(wc, `document.querySelectorAll('[role=treeitem]').length >= 2`, 15000));
  await js(wc, `__t.btn('Kill').click()`);
  await modalOpen(wc);
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: runaway download'); __t.set(__t.field('Type'), '10'); ${modalBtn('Kill')}.click()`);
  check('a process kill is accepted by the fleet server', await waitFor(wc, `/kill command for process 10 was accepted/.test(document.getElementById('main').innerText)`, 15000));

  // policies: drawer, dry run test, promote dialog
  await go(wc, '/policies');
  await js(wc, `__t.all('.datalist tbody .link-btn').find((b) => b.textContent.includes('E2E policy')).click()`);
  check('policy drawer shows versions and the promote action for a dry-run policy', await waitFor(wc, `document.querySelector('.drawer') && __t.btn('Promote to enforce') && /v1/.test(document.querySelector('.drawer').innerText)`));
  await js(wc, `__t.set(__t.field('Event ID', document.querySelector('.drawer')), ${JSON.stringify(plan.policyEventId)}); __t.btn('Run test').click()`);
  check('dry run test returns a decision', await waitFor(wc, `/Would decide/.test(document.querySelector('.drawer').innerText)`, 15000), await js(wc, `document.querySelector('.drawer').innerText.slice(-300)`));
  await js(wc, `__t.btn('Promote to enforce').click()`);
  await modalOpen(wc);
  check('promote asks for impact and a reason', await js(wc, `/starts blocking or asking/.test(document.querySelector('.modal').innerText) && ${modalBtn('Promote to enforce')}.disabled`));
  await js(wc, `__t.set(__t.field('Reason'), 'e2e: dry-run hits look right'); ${modalBtn('Promote to enforce')}.click()`);
  check('promote succeeds', await waitFor(wc, `!document.querySelector('.modal') && !document.querySelector('.drawer')`, 15000));
  check('the policy is now enforced', await waitFor(wc, `/Enforce/.test(document.getElementById('main').innerText)`, 10000));

  // global search
  await js(wc, `__t.set(document.querySelector('.gsearch input'), ${JSON.stringify(plan.device.hostname)}); document.querySelector('.gsearch button').click()`);
  check('top-bar search finds the device', await waitFor(wc, `/Search results for/.test(document.getElementById('main').innerText) && document.getElementById('main').innerText.includes(${JSON.stringify(plan.device.hostname)})`, 15000));

  // tenant switcher
  await go(wc, '/');
  await js(wc, `__t.set(document.querySelector('.tenant select'), ${JSON.stringify(plan.tenantB)})`);
  check('tenant switcher moves the session to the other tenant', await waitFor(wc, `document.getElementById('main').getAttribute('data-tenant') === ${JSON.stringify(plan.tenantB)}`, 15000));
  await settle(wc);
  const b = await js(wc, `document.getElementById('main').innerText`);
  check('the other tenant shows its own (empty) data', /No devices are enrolled yet/.test(b), b.slice(0, 200));
  await js(wc, `__t.set(document.querySelector('.tenant select'), ${JSON.stringify(plan.tenantA)})`);
  await waitFor(wc, `document.getElementById('main').getAttribute('data-tenant') === ${JSON.stringify(plan.tenantA)}`, 15000);

  // sign out returns to the sign-in screen and drops the token
  await js(wc, `__t.q('summary[aria-label^="Account menu"]').click()`);
  await js(wc, `__t.btn('Sign out').click()`);
  check('sign out clears the token and shows the sign-in screen', await waitFor(wc, `/Sign in to the fleet console/.test(document.body.innerText) && !sessionStorage.getItem('ct_console_token')`, 5000));
  win.destroy();
}

async function themeRuns() {
  for (const theme of ['dark', 'high-contrast']) {
    const run = { name: `owner-${theme}`, allowFailures: plan.owner.allow };
    const { win, wc } = await openRun(run);
    await wc.loadURL(`${plan.base}/console/#token=${plan.browseToken}`);
    await settle(wc);
    await js(wc, `localStorage.setItem('ct_console_theme', '${theme}')`);
    for (const r of plan.themeRoutes) await audit(run, wc, r.path, r.expect, `${theme}-${r.label}`);
    check(`theme ${theme} is applied from the stored choice`, await js(wc, `document.documentElement.getAttribute('data-theme') === '${theme}'`));
    win.destroy();
  }
}

async function widthRun(name, width, height, mobile) {
  const run = { name, width, height, mobile, allowFailures: plan.owner.allow };
  const { win, wc } = await openRun(run);
  await wc.loadURL(`${plan.base}/console/#token=${plan.browseToken}`);
  await settle(wc);
  for (const r of plan.widthRoutes) await audit(run, wc, r.path, r.expect, `${name}-${r.label}`);
  if (name === 'mobile') {
    await go(wc, '/approvals');
    const m = await js(wc, `(() => { const a = document.querySelector('.acard-actions .btn'); const r = a.getBoundingClientRect(); const cards = document.querySelector('.cards').getBoundingClientRect(); return { h: r.height, w: r.width, cardsW: cards.width, vw: window.innerWidth, detail: getComputedStyle(document.querySelector('.inbox-detail')).display }; })()`);
    check('mobile approvals: single column with large Approve and Deny buttons (>= 44 px)', m.h >= 44 && m.cardsW >= m.vw * 0.8 && m.detail === 'none', JSON.stringify(m));
    await js(wc, `document.querySelector('.acard-main').click()`);
    check('mobile approvals: tapping a card slides up the detail sheet', await waitFor(wc, `document.querySelector('.drawer') && /What happened/.test(document.querySelector('.drawer').innerText)`, 5000));
    await js(wc, `__t.btn('Close', document.querySelector('.drawer')).click()`);
    await js(wc, `document.querySelector('.menu-btn').click()`);
    check('mobile: the menu button opens the navigation', await waitFor(wc, `document.querySelector('nav.sidebar.open')`, 3000));
  }
  win.destroy();
}

async function roleRuns() {
  // analyst: no audit, no approvals
  let run = { name: 'analyst', allowFailures: plan.analyst.allow };
  let o = await openRun(run);
  await o.wc.loadURL(`${plan.base}/console/#token=${plan.analyst.token}`);
  await settle(o.wc);
  for (const r of plan.analyst.routes) await audit(run, o.wc, r.path, r.expect, r.label);
  const nav = await js(o.wc, `__t.all('nav.sidebar a').map((a) => a.textContent.trim())`);
  check('analyst navigation has no audit, approvals or tenants', !nav.some((n) => /Audit|Approvals|Tenants|Enrolment/.test(n)) && nav.includes('Devices') && nav.includes('Events'), nav.join(','));
  o.win.destroy();
  // developer: own devices and sessions only
  run = { name: 'developer', allowFailures: plan.developer.allow };
  o = await openRun(run);
  await o.wc.loadURL(`${plan.base}/console/#token=${plan.developer.token}`);
  await settle(o.wc);
  for (const r of plan.developer.routes) await audit(run, o.wc, r.path, r.expect, r.label);
  await go(o.wc, '/devices');
  const devRows = await js(o.wc, `document.querySelectorAll('.datalist tbody tr').length`);
  check('developer sees only their own device', devRows === 1, `rows=${devRows}`);
  const dnav = await js(o.wc, `__t.all('nav.sidebar a').map((a) => a.textContent.trim())`);
  check('developer navigation: home, devices, my sessions, approvals only', JSON.stringify(dnav) === JSON.stringify(['Home', 'Devices', 'My sessions', 'Approvals']), dnav.join(','));
  await go(o.wc, '/sessions');
  check('developer sessions list their own session and why something was blocked', await js(o.wc, `/e2e-session-dev/.test(document.getElementById('main').innerText) && /Why something was blocked/.test(document.getElementById('main').innerText) && !/e2e-session-other/.test(document.getElementById('main').innerText)`));
  o.win.destroy();
  // executive: posture only
  run = { name: 'executive', allowFailures: plan.executive.allow };
  o = await openRun(run);
  await o.wc.loadURL(`${plan.base}/console/#token=${plan.executive.token}`);
  await settle(o.wc);
  for (const r of plan.executive.routes) await audit(run, o.wc, r.path, r.expect, r.label);
  const enav = await js(o.wc, `__t.all('nav.sidebar a').map((a) => a.textContent.trim())`);
  check('executive navigation is Home only, with no raw events', JSON.stringify(enav) === JSON.stringify(['Home']), enav.join(','));
  o.win.destroy();
}

async function signInRuns() {
  let run = { name: 'signin' };
  let o = await openRun(run);
  await o.wc.loadURL(`${plan.base}/console/`);
  await settle(o.wc);
  const a = await js(o.wc, auditExpr({}));
  report.screens.push({ run: 'signin', route: '/', settled: true, textLength: a.text, h1: a.title, expectOk: /Sign in/.test(a.title), expect: 'Sign in', problems: a.problems });
  check('sign-in screen offers OIDC and SAML links back to /console/', await js(o.wc, `__t.all('a.btn').map((x) => x.getAttribute('href')).join(' ') === '/v2/auth/oidc/login?return_to=%2Fconsole%2F /v2/auth/saml/login?return_to=%2Fconsole%2F'`), await js(o.wc, `__t.all('a.btn').map((x) => x.getAttribute('href')).join(' ')`));
  // a garbage fragment token is ignored
  await o.wc.loadURL(`${plan.base}/console/devices#token=not-a-token`); // a different path, so the page really reloads
  await settle(o.wc);
  check('a malformed token in the fragment is ignored and removed', await js(o.wc, `/Sign in to the fleet console/.test(document.body.innerText) && !location.hash && !sessionStorage.getItem('ct_console_token')`));
  o.win.destroy();
  // a well-formed but unknown token ends at the sign-in screen with the expired notice
  run = { name: 'signin-expired', allowFailures: [{ status: 401, path: '/v2/me' }] };
  o = await openRun(run);
  await o.wc.loadURL(`${plan.base}/console/#token=cts_${'A'.repeat(43)}`);
  check('a refused session returns to sign-in with the expired notice', await waitFor(o.wc, `/Your session ended/.test(document.body.innerText) && !sessionStorage.getItem('ct_console_token')`, 15000));
  o.win.destroy();
}

// Visual regression capture (item 52, started by scripts/e2e-console.mjs with CT_CONSOLE_VISUAL=1 and a fixed-clock fixture): the same screens
// in light, dark and high contrast at 1280x800. The page clock is fixed before any page script runs, so every relative time is the same on every run.
async function visualRuns() {
  for (const theme of ['light', 'dark', 'high-contrast']) {
    const run = { name: `visual-${theme}`, allowFailures: [], freeze: plan.fixedNow };
    const { win, wc } = await openRun(run);
    console.log(`visual run ${theme}: window open`);
    // Windows clamps a new window to the screen (CI runners have a small one); a resize after creation is not clamped
    win.setContentSize(1280, 800);
    win.show();
    console.log(`visual run ${theme}: debugger ready`);
    await wc.loadURL(`${plan.base}/console/#token=${plan.token}`);
    console.log(`visual run ${theme}: loaded, settling`);
    await settle(wc);
    await js(wc, `localStorage.setItem('ct_console_theme', '${theme}')`);
    for (const r of plan.routes) {
      console.log(`visual run ${theme}: ${r.path}`);
      if (!(await go(wc, r.path))) report.errors.push(`[${run.name}] ${r.path} never finished loading`);
      const text = await js(wc, `document.getElementById('main').innerText`);
      if (!new RegExp(r.expect, 'i').test(text)) report.errors.push(`[${run.name}] ${r.path}: expected /${r.expect}/ not found`);
      await wc.insertCSS('*, *::before, *::after { animation: none !important; transition: none !important; caret-color: transparent !important; pointer-events: none !important; }'); /* no :hover from the real mouse over the window */ // insertCSS is not subject to the page's strict CSP
      if (!(await waitFor(wc, `document.documentElement.getAttribute('data-theme') === '${theme}'`, 5000))) report.errors.push(`[${run.name}] theme ${theme} was not applied`);
      // the page must have painted (window showing, fonts loaded, two frames drawn, the screen's content present) before the capture; a blank frame is a failed capture
      // polled, never awaited inside the page: a window that is not drawing never runs requestAnimationFrame, and an awaited promise would hang the run
      await js(wc, `(() => { window.__frames = 0; const tick = () => { window.__frames++; requestAnimationFrame(tick); }; requestAnimationFrame(tick); })()`);
      let painted = false;
      for (const t0 = Date.now(); !painted && Date.now() - t0 < 20000; await sleep(100)) painted = await js(wc, `window.__frames >= 2 && document.fonts.status === 'loaded' && document.visibilityState === 'visible' && !!document.getElementById('main') && document.getElementById('main').innerText.trim().length > 0`);
      if (!painted) report.errors.push(`[${run.name}] ${r.path} never painted`);
      // capture only is retried (the compositor sometimes never answers); the page checks above are never retried
      let img = null;
      for (let attempt = 0; !img && attempt < 3; attempt++) {
        wc.invalidate();
        img = await Promise.race([wc.capturePage(), sleep(15000).then(() => null)]);
        if (!img) console.warn(`visual run ${theme}: capture of ${r.path} did not settle in 15 s, retry ${attempt + 1} of 3`);
      }
      if (!img) { report.errors.push(`[${run.name}] ${r.path} could not be captured`); continue; }
      fs.writeFileSync(path.join(plan.out, `${theme}-${r.label}.png`), img.toPNG());
    }
    win.destroy();
  }
}

(async () => {
  try {
    fs.mkdirSync(plan.out, { recursive: true });
    await app.whenReady();
    if (process.env.CT_CONSOLE_VISUAL) { try { await visualRuns(); } catch (e) { report.errors.push(`visual run failed: ${e && e.stack ? e.stack : e}`); } fs.writeFileSync(path.join(plan.out, 'report.json'), JSON.stringify(report, null, 2)); app.exit(0); return; }
    for (const [name, f] of [['owner', ownerRun], ['themes', themeRuns], ['tablet', () => widthRun('tablet', 820, 1100, false)], ['mobile', () => widthRun('mobile', 375, 812, true)], ['roles', roleRuns], ['signin', signInRuns]]) {
      console.log(`e2e run: ${name}`); try { await f(); } catch (e) { report.errors.push(`run ${name} failed: ${e && e.stack ? e.stack : e}`); }
    }
  } catch (e) {
    report.errors.push(`e2e script failure: ${e && e.stack ? e.stack : e}`);
  }
  fs.writeFileSync(path.join(plan.out, 'report.json'), JSON.stringify(report, null, 2));
  console.log('e2e done'); app.exit(0);
})();
