// App: sign-in gate, the signed-in shell (left sidebar, top bar with tenant switcher, search, bell and user menu) and routing.
import { useEffect, useState, type ReactNode } from 'react';
import { Icon, Logo } from '../../src/renderer/ui/components.tsx';
import { THEMES } from '../../src/renderer/ui/tokens.ts';
import { ct, ctn, type ConsoleKey } from './strings.ts';
import { authState, get, getToken, post, replaceSession, subscribeAuth, subscribeSync, sync } from './api.ts';
import { AppContext, applyTheme, storedTheme, useApp, type ThemeChoice } from './app-context.tsx';
import { useAsync, useInterval } from './hooks.ts';
import { match, navigate, useLocation } from './router.ts';
import { activeView, navFor, viewsFor, type NavGroup, type ViewId } from './vm/nav.ts';
import { can, requiredRole } from './vm/permissions.ts';
import { classify } from './vm/errors.ts';
import { loginUrl } from './vm/token.ts';
import { posture24h } from './screens/data.ts';
import type { Approval, Device, Me, Page } from './types.ts';
import { Banner, DeniedState, ErrorState, PageHeader, Skeleton, UnavailableState } from './components/common.tsx';
import { Home } from './screens/Home.tsx';
import { DeviceDetail, Devices } from './screens/Devices.tsx';
import { Enrolment } from './screens/Enrolment.tsx';
import { Policies } from './screens/Policies.tsx';
import { Approvals } from './screens/Approvals.tsx';
import { Alerts, Events } from './screens/Events.tsx';
import { IncidentPage } from './screens/Incidents.tsx';
import { Access, Tenants } from './screens/Access.tsx';
import { Audit } from './screens/Audit.tsx';
import { Onboarding } from './screens/Onboarding.tsx';
import { Backups, Consent, Escalations } from './screens/Compliance.tsx';
import { Search, Sessions } from './screens/Search.tsx';
import { Hunt } from './screens/Hunt.tsx';
import { Quarantine, Ransomware } from './screens/Protection.tsx';
import { Applications, DeviceControl, Dlp } from './screens/EndpointRules.tsx';
import { Checks, Extensions, Vulnerabilities } from './screens/Posture.tsx';
import { Email } from './screens/Email.tsx';
import { Privileged } from './screens/Privileged.tsx';

function useToken() {
  const [t, setT] = useState(getToken());
  useEffect(() => subscribeAuth(() => setT(getToken())), []);
  return t;
}

export function SignIn() {
  const back = location.pathname + location.search;
  return (
    <main className="signin" id="main">
      <div className="signin-card">
        <Logo size={40} />
        <h1>{ct('auth.title')}</h1>
        {authState.expired && <p className="notice notice-warn" role="alert">{ct('auth.expired')}</p>}
        <p className="muted">{ct('auth.sub')}</p>
        <div className="signin-actions">
          <a className="btn primary lg" href={loginUrl('oidc', back)}>{ct('auth.oidc')}</a>
          <a className="btn lg" href={loginUrl('saml', back)}>{ct('auth.saml')}</a>
        </div>
        <p className="muted">{ct('auth.sso_unconfigured')}</p>
        <p className="muted">{ct('auth.break_glass')}</p>
      </div>
    </main>
  );
}

const ROUTES: { pattern: string; title: ConsoleKey; ops: string[]; render: (p: Record<string, string>) => ReactNode }[] = [
  { pattern: '/', title: 'nav.home', ops: [], render: () => <Home /> },
  { pattern: '/devices', title: 'nav.devices', ops: ['listDevices'], render: () => <Devices /> },
  { pattern: '/devices/:id', title: 'nav.devices', ops: ['getDevice'], render: (p) => <DeviceDetail id={p.id!} /> },
  { pattern: '/sessions', title: 'nav.sessions', ops: ['listEvents'], render: () => <Sessions /> },
  { pattern: '/enrolment', title: 'nav.enrolment', ops: ['listEnrolmentTokens'], render: () => <Enrolment /> },
  { pattern: '/policies', title: 'nav.policies', ops: ['listPolicies'], render: () => <Policies /> },
  { pattern: '/approvals', title: 'nav.approvals', ops: ['listApprovals'], render: () => <Approvals /> },
  { pattern: '/events', title: 'nav.events', ops: ['listEvents'], render: () => <Events /> },
  { pattern: '/alerts', title: 'nav.alerts', ops: ['listEvents'], render: () => <Alerts /> },
  { pattern: '/alerts/incidents/:id', title: 'inc.title', ops: ['getIncident'], render: (p) => <IncidentPage key={p.id} id={p.id!} /> },
  { pattern: '/access', title: 'nav.access', ops: ['listRoleBindings'], render: () => <Access /> },
  { pattern: '/tenants', title: 'nav.tenants', ops: ['listTenants'], render: () => <Tenants /> },
  { pattern: '/audit', title: 'nav.audit', ops: ['listAudit'], render: () => <Audit /> },
  { pattern: '/onboarding', title: 'nav.onboarding', ops: ['listEnrolmentTokens'], render: () => <Onboarding /> },
  { pattern: '/consent', title: 'nav.consent', ops: ['listConsents'], render: () => <Consent /> },
  { pattern: '/escalations', title: 'nav.escalations', ops: ['listEscalations'], render: () => <Escalations /> },
  { pattern: '/backups', title: 'nav.backups', ops: ['listBackups'], render: () => <Backups /> },
  { pattern: '/hunt', title: 'nav.hunt', ops: ['hunt'], render: () => <Hunt /> },
  { pattern: '/quarantine', title: 'nav.quarantine', ops: ['listQuarantine'], render: () => <Quarantine /> },
  { pattern: '/ransomware', title: 'nav.ransomware', ops: ['listRansomwareIncidents'], render: () => <Ransomware /> },
  { pattern: '/applications', title: 'nav.applications', ops: ['listAppRules'], render: () => <Applications /> },
  { pattern: '/device-control', title: 'nav.device_control', ops: ['listDeviceControlRules'], render: () => <DeviceControl /> },
  { pattern: '/dlp', title: 'nav.dlp', ops: ['listDlpRules'], render: () => <Dlp /> },
  { pattern: '/vulnerabilities', title: 'nav.vulnerabilities', ops: ['listVulnerabilities'], render: () => <Vulnerabilities /> },
  { pattern: '/extensions', title: 'nav.extensions', ops: ['listBrowserExtensions'], render: () => <Extensions /> },
  { pattern: '/checks', title: 'nav.checks', ops: ['getChecksSummary'], render: () => <Checks /> },
  { pattern: '/email', title: 'nav.email', ops: ['listMailVerdicts'], render: () => <Email /> },
  { pattern: '/privileged', title: 'nav.privileged', ops: ['listPrivilegedMode'], render: () => <Privileged /> },
  { pattern: '/search', title: 'nav.home', ops: [], render: () => <Search /> },
];

function Routes() {
  const { me } = useApp();
  const loc = useLocation();
  for (const r of ROUTES) {
    const m = match(r.pattern, loc.path.length > 1 ? loc.path.replace(/\/$/, '') : loc.path);
    if (!m) continue;
    const missing = r.ops.find((o) => !can(me, o));
    if (missing) return <><PageHeader title={ct(r.title)} /><DeniedState role={requiredRole(missing)} /></>;
    return <>{r.render(m)}</>;
  }
  return <><PageHeader title={ct('err.not_found')} /><div className="state" role="alert"><a className="btn primary" href="/console/" onClick={(e) => { e.preventDefault(); navigate('/'); }}>{ct('nav.home')}</a></div></>;
}

const GROUPS: NavGroup[] = ['operate', 'endpoint', 'govern', 'admin'];
function Sidebar({ open, onNavigate }: { open: boolean; onNavigate: () => void }) {
  const { me, view } = useApp();
  const loc = useLocation();
  const items = navFor(me, view);
  return (
    <nav className={`sidebar${open ? ' open' : ''}`} aria-label={ct('nav.label')}>
      <div className="brand"><Logo size={22} /><span>{ct('app.name')}</span></div>
      {GROUPS.map((g) => {
        const list = items.filter((i) => i.group === g);
        if (!list.length) return null;
        return (
          <div key={g} className="nav-group">
            {g !== 'operate' && <div className="nav-h">{ct(`nav.group.${g}`)}</div>}
            {list.map((i) => {
              const current = i.path === '/' ? loc.path === '/' : loc.path === i.path || loc.path.startsWith(`${i.path}/`);
              return (
                <a key={i.id} href={`/console${i.path === '/' ? '/' : i.path}`} className="nav-link" aria-current={current ? 'page' : undefined}
                  onClick={(e) => { e.preventDefault(); navigate(i.path); onNavigate(); }}>
                  <Icon name={i.icon} /><span>{ct(i.label)}</span>
                </a>
              );
            })}
          </div>
        );
      })}
    </nav>
  );
}

/** Pending approvals, high and critical events and silent devices: the bell's numbers, refreshed every 30 seconds. */
function useAttention(me: Me) {
  const read = async () => {
    const out = { approvals: 0, alerts: 0, silent: 0 };
    const tasks: Promise<void>[] = [];
    if (can(me, 'listApprovals')) tasks.push(get<Page<Approval>>('/v2/approvals', { status: 'pending', limit: 100 }).then((p) => { out.approvals = p.items.length; }, () => {}));
    if (can(me, 'query')) tasks.push(posture24h().then((s) => { out.alerts = (s.CRITICAL ?? 0) + (s.HIGH ?? 0); }, () => {}));
    if (can(me, 'listDevices')) tasks.push(get<Page<Device>>('/v2/devices', { status: 'active', limit: 500 }).then((p) => { out.silent = p.items.filter((d) => d.last_seen == null || Date.now() - d.last_seen > 15 * 60_000).length; }, () => {}));
    await Promise.all(tasks);
    return out;
  };
  const a = useAsync(read, [me.user_id, me.tenant_id]);
  useInterval(a.reload, 30_000);
  return a.data ?? { approvals: 0, alerts: 0, silent: 0 };
}

function TopBar({ onMenu }: { onMenu: () => void }) {
  const { me, view, setView, switchTenant } = useApp();
  const [q, setQ] = useState('');
  const [theme, setTheme] = useState<ThemeChoice>(storedTheme());
  const att = useAttention(me);
  const total = att.approvals + att.alerts + att.silent;
  const [busy, setBusy] = useState(false);
  return (
    <header className="topbar">
      <button className="btn menu-btn" onClick={onMenu} aria-label={ct('top.menu')}>☰</button>
      <label className="tenant">
        <span className="sr-only">{ct('top.tenant')}</span>
        <select className="input" aria-label={ct('top.tenant')} value={me.tenant_id} disabled={busy || me.tenants.length < 2}
          onChange={(e) => { setBusy(true); void switchTenant(e.target.value).finally(() => setBusy(false)); }}>
          {me.tenants.map((t) => <option key={t.tenant_id} value={t.tenant_id}>{t.name}</option>)}
        </select>
      </label>
      <form className="gsearch" role="search" onSubmit={(e) => { e.preventDefault(); if (q.trim()) navigate(`/search?q=${encodeURIComponent(q.trim())}`); }}>
        <input className="input" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={ct('top.search')} aria-label={ct('top.search')} maxLength={200} />
        <button className="btn" type="submit">{ct('top.search_go')}</button>
      </form>
      <span className="grow" />
      <details className="menu">
        <summary className="btn" aria-label={total > 0 ? `${ct('top.bell')}: ${total}` : ct('top.bell')}>
          <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M3.5 11.5h9l-1.2-1.6V7a3.3 3.3 0 0 0-6.6 0v2.9zM6.8 13.5a1.3 1.3 0 0 0 2.4 0" /></svg>
          {total > 0 && <span className="bell-n num">{total}</span>}
        </summary>
        <div className="menu-pop" role="status" aria-live="polite">
          {total === 0 && <p className="muted">{ct('bell.none')}</p>}
          {att.approvals > 0 && <a href="/console/approvals" onClick={(e) => { e.preventDefault(); navigate('/approvals'); }}>{ct('bell.approvals', { count: att.approvals })}</a>}
          {att.alerts > 0 && <a href="/console/alerts" onClick={(e) => { e.preventDefault(); navigate('/alerts'); }}>{ctn('bell.alerts', att.alerts)}</a>}
          {att.silent > 0 && <a href="/console/devices" onClick={(e) => { e.preventDefault(); navigate('/devices'); }}>{ct('bell.silent', { count: att.silent })}</a>}
        </div>
      </details>
      <details className="menu">
        <summary className="btn" aria-label={`${ct('top.user')}: ${me.email}`}>{me.email}</summary>
        <div className="menu-pop">
          <p className="muted">{me.roles.join(', ') || ct('common.none')}</p>
          <label className="field"><span>{ct('top.theme')}</span>
            <select className="input" value={theme} onChange={(e) => { const v = e.target.value as ThemeChoice; setTheme(v); applyTheme(v); }}>
              <option value="system">{ct('theme.system')}</option>
              {THEMES.map((t) => <option key={t} value={t}>{ct(`theme.${t}`)}</option>)}
            </select>
          </label>
          {viewsFor(me).length > 1 && (
            <label className="field"><span>{ct('top.view')}</span>
              <select className="input" value={view} onChange={(e) => setView(e.target.value as ViewId)}>
                {viewsFor(me).map((v) => <option key={v} value={v}>{ct(`view.${v}`)}</option>)}
              </select>
            </label>
          )}
          <button className="btn" onClick={() => replaceSession(null)}>{ct('top.signout')}</button>
        </div>
      </details>
    </header>
  );
}

function Shell() {
  const [menu, setMenu] = useState(false);
  const [, setTick] = useState(0);
  useEffect(() => subscribeSync(() => setTick((n) => n + 1)), []);
  const loc = useLocation();
  useEffect(() => { document.getElementById('main')?.focus({ preventScroll: true }); window.scrollTo(0, 0); }, [loc.path]);
  const { me, view } = useApp();
  return (
    <div className="shell">
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus(); }}>{ct('app.skip')}</a>
      <Sidebar open={menu} onNavigate={() => setMenu(false)} />
      {menu && <div className="scrim nav-scrim" onClick={() => setMenu(false)} />}
      <div className="col">
        <TopBar onMenu={() => setMenu((m) => !m)} />
        {sync.failing && <Banner kind="offline" lastSync={sync.lastSync} />}
        <main id="main" tabIndex={-1} className="main" data-view={view} data-tenant={me.tenant_id}>
          <Routes />
        </main>
      </div>
    </div>
  );
}

function Authed({ token }: { token: string }) {
  const [view, setViewState] = useState<string | null>(() => { try { return sessionStorage.getItem('ct_console_view'); } catch { return null; } });
  const [epoch, setEpoch] = useState(0);
  const meQ = useAsync(() => get<Me>('/v2/me'), [token, epoch]);
  if (meQ.loading && !meQ.data) return <div className="boot" role="status"><Skeleton rows={3} /><span className="sr-only">{ct('auth.loading')}</span></div>;
  if (!meQ.data) {
    const f = classify(meQ.error);
    if (f.kind === 'unavailable') return <UnavailableState what="unavail.live" />;
    return <div className="boot"><ErrorState message={f.kind === 'error' ? f.message : ct('err.network')} supportId={f.kind === 'error' ? f.support_id : '-'} onRetry={meQ.reload} /></div>;
  }
  const me = meQ.data;
  const current = activeView(me, view);
  const setView = (v: ViewId) => { setViewState(v); try { sessionStorage.setItem('ct_console_view', v); } catch { /* not persisted */ } navigate('/'); };
  const switchTenant = async (id: string) => {
    const r = await post<{ access_token: string }>('/v2/auth/switch-tenant', { tenant_id: id });
    replaceSession(r.access_token);
    setEpoch((n) => n + 1);
    navigate('/');
  };
  return <AppContext.Provider value={{ me, view: current, setView, switchTenant, refreshMe: meQ.reload }}><Shell key={`${me.tenant_id}:${epoch}`} /></AppContext.Provider>;
}

export function App() {
  const token = useToken();
  useEffect(() => { document.documentElement.lang = 'en'; }, []);
  if (!token) return <SignIn />;
  return <Authed token={token} />;
}
