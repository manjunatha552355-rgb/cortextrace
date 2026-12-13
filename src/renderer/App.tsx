import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { invoke, useQuery, RANGES, type RangeId } from './lib.ts';
import {
  Icon, Logo, Segmented, ReasonHost, mutate, SkipLink, LiveRegion, announce, CommandPalette, ShortcutSheet, useGlobalShortcuts, StateView, applyTheme, t,
  DESKTOP_NAV, VIEWS, VIEW_LABEL, viewAllows, requiredRoleFor, INBOX_SHORTCUTS, setSaver, type View, type PaletteItem,
} from './ui.tsx';
import { HomePage } from './pages/home.tsx';
import { IncidentPage } from './pages/incident.tsx';
import { ReportsPage } from './pages/reports.tsx';
import { HelpPage } from './pages/help.tsx';
import { AuditPage } from './pages/audit.tsx';
import { GateModal, ApprovalsPage, DecisionsPage, GatePoliciesPage, NetworkControlPage } from './pages/gate.tsx';
import { OverviewPage } from './pages/overview.tsx';
import { LivePage } from './pages/live.tsx';
import { McpToolsPage, PackagesPage, ClassificationPage, AiProvidersPage, ThreatIntelPage } from './pages/supply.tsx';
import { AgentsPage, SessionsPage, SessionDetailPage } from './pages/agents.tsx';
import { ThreatsPage, PoliciesPage } from './pages/threats.tsx';
import { TimelinePage, ExplorerPage, ProcessesPage, EXPLORERS } from './pages/explore.tsx';
import { GraphPage } from './pages/graph.tsx';
import { AnalyticsPage, HealthPage } from './pages/analytics.tsx';
import { SettingsPage, Onboarding } from './pages/settings.tsx';
import { CompliancePage } from './pages/compliance.tsx';
import { MarketplacePage } from './pages/marketplace.tsx';
import { CanariesPage, UsagePage, SandboxPage, UpdatesPage, BrowserPage, BehaviourPage } from './pages/advanced.tsx';
import { SecretsPage, RedactionToast } from './pages/secrets.tsx';
import { EndpointPage } from './pages/endpoint.tsx';
import { ConsentScreen, ConsentBanner, ConsentAdminPage, EscalationsPage } from './pages/governance.tsx';
import { RulesPage, PosturePage, IdentityPage, NotificationsPage, SiemPage, AiInventoryPage, ConnectorsPage } from './pages/integrations.tsx';

export interface Route { page: string; params: Record<string, string> }
export interface PageProps {
  route: Route;
  nav: (page: string, params?: Record<string, string>) => void;
  range: RangeId;
  from: number;
  to: number;
}

const pref = (k: string, d: string) => { try { return localStorage.getItem(k) ?? d; } catch { return d; } };
// a detail page is allowed when the page it belongs to is
const PARENT: Record<string, string> = { incident: 'threats' };
const toB64 = (u: Uint8Array) => { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(s); };

function parseHash(): Route {
  const [page = 'home', query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  return { page: page || 'home', params: Object.fromEntries(new URLSearchParams(query)) };
}

export function App() {
  const [route, setRoute] = useState<Route>(parseHash);
  const [range, setRange] = useState<RangeId>(() => (localStorage.getItem('range') as RangeId) || '24h');
  const [now, setNow] = useState(Date.now());
  // offline state (global UI rules): this app is local-first, so only remote anchoring, webhooks and exports need the network
  const [online, setOnline] = useState(navigator.onLine);
  const lastOnline = useRef(Date.now());
  useEffect(() => {
    const up = () => { lastOnline.current = Date.now(); setOnline(true); }, down = () => { lastOnline.current = Date.now(); setOnline(false); };
    window.addEventListener('online', up); window.addEventListener('offline', down);
    return () => { window.removeEventListener('online', up); window.removeEventListener('offline', down); };
  }, []);
  const [view, setViewState] = useState<View>(() => { const v = pref('ct.view', 'admin') as View; return VIEWS.includes(v) ? v : 'admin'; });
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [shortcutsOn, setShortcutsOn] = useState(() => pref('ct.shortcuts', 'on') !== 'off');
  const setView = (v: View) => { setViewState(v); localStorage.setItem('ct.view', v); };
  const { data: cfg, refetch: refetchCfg } = useQuery<any>('config.get', null, { interval: 10_000 });
  const { data: consent, refetch: refetchConsent } = useQuery<any>('consent.status', null, { interval: 5_000 });
  const [deferred, setDeferred] = useState(false);
  const { data: sys } = useQuery<any>('system', null, { interval: 15_000 });
  const { data: openAlerts } = useQuery<any[]>('alerts', { status: 'open', from: Date.now() - 86400_000 }, { interval: 10_000 });

  useEffect(() => {
    const h = () => setRoute(parseHash());
    window.addEventListener('hashchange', h);
    const off = window.cortex.onNavigate((t) => {
      location.hash = `#/${t.page}${t.tab ? `?tab=${t.tab}` : ''}`;
      // Tray 'Pause monitoring…': pausing weakens protection, so it goes through the reason dialog here.
      if (t.action === 'pause') void mutate('config.update', { patch: { monitoring: { paused: true } } });
    });
    const tick = setInterval(() => setNow(Date.now()), 5000);
    return () => { window.removeEventListener('hashchange', h); off(); clearInterval(tick); };
  }, []);

  useEffect(() => { applyTheme(cfg?.config?.ui?.theme); }, [cfg?.config?.ui?.theme]);
  // per-user display preferences (item 59): density, language and shortcuts are stored on this device
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.density = pref('ct.density', 'comfortable');
    root.lang = 'en'; root.dir = 'ltr'; // Hindi and Kannada catalogues are pending; right-to-left is ready via dir
    setSaver(async (name, data, mime) => { await invoke('export.save', typeof data === 'string' ? { name, mime, text: data } : { name, mime, base64: toB64(data) }); });
    const onStorage = () => setShortcutsOn(pref('ct.shortcuts', 'on') !== 'off');
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);
  // new critical alerts are announced politely to screen readers
  const seenCritical = useRef<Set<string> | null>(null);
  useEffect(() => {
    if (!openAlerts) return;
    const crit = openAlerts.filter((a) => a.severity === 'CRITICAL');
    if (seenCritical.current) for (const a of crit) if (!seenCritical.current.has(a.alert_id)) announce(t('shell.new_critical', { title: a.title }));
    seenCritical.current = new Set(crit.map((a) => a.alert_id));
  }, [openAlerts]);

  const nav = useCallback((page: string, params: Record<string, string> = {}) => {
    const q = new URLSearchParams(params).toString();
    location.hash = `#/${page}${q ? `?${q}` : ''}`;
  }, []);

  const changeRange = (r: RangeId) => { setRange(r); localStorage.setItem('range', r); };
  const to = now + 1000;
  const from = to - RANGES.find((r) => r.id === range)!.ms;
  const nav_ = DESKTOP_NAV[view];
  const pages = nav_.flatMap((g) => g.items);
  const titleOf = (page: string) => pages.find((i) => i.id === page)?.label ?? DESKTOP_NAV.admin.flatMap((g) => g.items).find((i) => i.id === page)?.label ?? (page === 'incident' ? t('shell.incident') : t('shell.home'));
  const GO: Record<string, string> = { home: 'home', feed: 'live', approvals: 'approvals', incidents: 'threats', settings: 'settings' };
  const onboarding = !!cfg && !cfg.config.ui.onboarded;
  useGlobalShortcuts((target) => {
    if (target === 'palette') setPaletteOpen(true);
    else if (target === 'help') setHelpOpen(true);
    else if (GO[target]) nav(GO[target]!);
  }, shortcutsOn && !onboarding);


  const paused = cfg?.config?.monitoring?.paused;
  const degraded = sys && (sys.collectors.some((c: any) => c.state === 'degraded') || !sys.database.ok || cfg?.startup_errors?.length);
  const props: PageProps = { route, nav, range, from, to };
  const allowed = viewAllows(DESKTOP_NAV, view, PARENT[route.page] ?? route.page) || (route.page === 'overview' && view === 'admin');
  const pageTitle = route.page === 'sessions' && route.params.id ? t('shell.session') : titleOf(route.page);
  useEffect(() => { document.title = `${pageTitle} · CorteXtrace`; }, [pageTitle]);

  if (onboarding) {
    return <><ReasonHost /><Onboarding cfg={cfg} done={async () => {
      await invoke('config.update', { patch: { ui: { onboarded: true } } });
      // Personal mode (v1): the notice is acknowledged once at onboarding for the record; it never gates collection.
      if (consent?.needs_prompt && !consent.blocking) await invoke('consent.give', { choices: { [consent.notice.items[0].id]: true }, notice_version: consent.notice.version }).catch(() => undefined);
      await refetchCfg(); await refetchConsent();
    }} /></>;
  }
  // Item 76: on managed devices nothing is collected and nothing else is shown until the notice is answered.
  if (consent?.needs_prompt && consent.blocking && !deferred) return <><ReasonHost /><ConsentScreen status={consent} onAnswered={() => { setDeferred(true); void refetchConsent(); }} /></>;


  let page: ReactNode;
  const explorer = EXPLORERS[route.page];
  if (!allowed) {
    page = <StateView state={{ kind: 'permission_denied', required_role: requiredRoleFor(route.page) }}>{null}</StateView>;
  } else switch (route.page) {
    case 'home': page = <HomePage {...props} />; break;
    case 'incident': page = <IncidentPage {...props} />; break;
    case 'reports': page = <ReportsPage {...props} />; break;
    case 'help': page = <HelpPage {...props} />; break;
    case 'overview': page = <OverviewPage {...props} />; break;
    case 'live': page = <LivePage {...props} />; break;
    case 'agents': page = <AgentsPage {...props} />; break;
    case 'sessions': page = route.params.id ? <SessionDetailPage {...props} /> : <SessionsPage {...props} />; break;
    case 'threats': page = <ThreatsPage {...props} />; break;
    case 'timeline': page = <TimelinePage {...props} />; break;
    case 'graph': page = <GraphPage {...props} />; break;
    case 'processes': page = <ProcessesPage {...props} />; break;
    case 'policies': page = <PoliciesPage {...props} />; break;
    case 'analytics': page = <AnalyticsPage {...props} />; break;
    case 'health': page = <HealthPage {...props} />; break;
    case 'settings': page = <SettingsPage {...props} />; break;
    case 'consent': page = <ConsentAdminPage {...props} />; break;
    case 'escalations': page = <EscalationsPage {...props} />; break;
    case 'endpoint': page = <EndpointPage {...props} />; break;
    case 'audit': page = <AuditPage {...props} />; break;
    case 'approvals': page = <ApprovalsPage {...props} />; break;
    case 'decisions': page = <DecisionsPage {...props} />; break;
    case 'gate-policies': page = <GatePoliciesPage {...props} />; break;
    case 'network-control': page = <NetworkControlPage {...props} />; break;
    case 'canaries': page = <CanariesPage {...props} />; break;
    case 'usage': page = <UsagePage {...props} />; break;
    case 'sandbox': page = <SandboxPage {...props} />; break;
    case 'updates': page = <UpdatesPage {...props} />; break;
    case 'browser': page = <BrowserPage {...props} />; break;
    case 'behaviour': page = <BehaviourPage {...props} />; break;
    case 'secrets': page = <SecretsPage {...props} />; break;
    case 'mcp-tools': page = <McpToolsPage {...props} />; break;
    case 'packages': page = <PackagesPage {...props} />; break;
    case 'classification': page = <ClassificationPage {...props} />; break;
    case 'ai-providers': page = <AiProvidersPage {...props} />; break;
    case 'threat-intel': page = <ThreatIntelPage {...props} />; break;
    case 'posture': page = <PosturePage {...props} />; break;
    case 'rules': page = <RulesPage {...props} />; break;
    case 'identity': page = <IdentityPage {...props} />; break;
    case 'ai-inventory': page = <AiInventoryPage {...props} />; break;
    case 'notifications': page = <NotificationsPage {...props} />; break;
    case 'siem': page = <SiemPage {...props} />; break;
    case 'connectors': page = <ConnectorsPage {...props} />; break;
    case 'compliance': page = <CompliancePage {...props} />; break;
    case 'marketplace': page = <MarketplacePage {...props} />; break;
    default: page = explorer ? <ExplorerPage {...props} kind={route.page} /> : <HomePage {...props} />;
  }
  const showRange = allowed && !['home', 'incident', 'canaries', 'compliance', 'marketplace', 'sandbox', 'updates', 'browser', 'behaviour', 'reports', 'help', 'settings', 'policies', 'health', 'processes', 'agents', 'audit', 'approvals', 'decisions', 'gate-policies', 'network-control', 'mcp-tools', 'packages', 'classification', 'ai-providers', 'threat-intel', 'secrets', 'consent', 'escalations', 'posture', 'rules', 'identity', 'ai-inventory', 'notifications', 'siem', 'connectors'].includes(route.page) && !(route.page === 'sessions' && route.params.id);
  const palette: PaletteItem[] = [
    ...pages.map((i) => ({ id: `go-${i.id}`, label: i.label, group: t('shell.go_to'), run: () => nav(i.id) })),
    { id: 'act-pause', label: paused ? t('shell.resume') : t('shell.pause'), group: t('shell.action'), run: () => { void mutate('config.update', { patch: { monitoring: { paused: !paused } } }).then(() => refetchCfg()); } },
    { id: 'act-help', label: t('shell.show_shortcuts'), group: t('shell.action'), run: () => setHelpOpen(true) },
    ...VIEWS.filter((v) => v !== view).map((v) => ({ id: `view-${v}`, label: t('shell.switch_view', { view: VIEW_LABEL[v] }), group: t('shell.action'), run: () => { setView(v); nav('home'); } })),
  ];

  return (
    <div className="app">
      <SkipLink />
      <LiveRegion />
      <nav className="sidebar" aria-label={t('shell.main_nav')}>
        <div className="brand"><Logo /> {t('shell.name')}</div>
        <div className="view-switch">
          <label className="sr-only" htmlFor="view-select">{t('view.switch')}</label>
          <select id="view-select" className="input" style={{ width: '100%' }} value={view} onChange={(e) => { setView(e.target.value as View); nav('home'); }}>
            {VIEWS.map((v) => <option key={v} value={v}>{t('view.label')}: {VIEW_LABEL[v]}</option>)}
          </select>
        </div>
        <div className="nav">
          {nav_.map((g) => (
            <div key={g.group} role="group" aria-label={g.group}>
              <div className="nav-group" aria-hidden="true">{g.group}</div>
              {g.items.map((it) => (
                <button key={it.id} aria-current={route.page === it.id || PARENT[route.page] === it.id ? 'page' : undefined} onClick={() => nav(it.id)}>
                  <Icon name={it.icon} />{it.label}
                  {it.id === 'threats' && !!openAlerts?.length && <span className="count" aria-label={`${openAlerts.length} open alerts`}>{openAlerts.length}</span>}
                </button>
              ))}
            </div>
          ))}
        </div>
        <div className="sidebar-foot">
          <div className="status-line" role="status">
            <span className={`dot ${paused ? 'paused' : degraded ? 'degraded' : ''}`} aria-hidden="true" />
            {paused ? t('shell.paused') : degraded ? t('shell.degraded') : t('shell.active')}
          </div>
          <button className="btn sm" onClick={async () => { await mutate('config.update', { patch: { monitoring: { paused: !paused } } }); await refetchCfg(); }}>
            {paused ? t('shell.resume') : t('shell.pause')}
          </button>
        </div>
      </nav>
      <div className="main">
        <header className="topbar">
          <h1>{route.page === 'sessions' && route.params.id ? <><a className="crumb" href="#/sessions">{t('shell.sessions')} /</a> {t('shell.session')}</> : route.page === 'incident' ? <><a className="crumb" href="#/threats">{t('shell.incidents')} /</a> {t('shell.incident')}</> : pageTitle}</h1>
          <div className="spacer" />
          {cfg?.config?.mode?.air_gapped && <span className="badge" data-testid="air-gapped-badge"><Icon name="health" size={12} /> {t('shell.air_gapped')}</span>}
          <button className="btn sm" onClick={() => setPaletteOpen(true)} aria-keyshortcuts="Control+K Meta+K">{t('shell.search_actions')} <kbd>Ctrl K</kbd></button>
          {showRange && <Segmented label={t('shell.time_range')} value={range} options={RANGES.map((r) => ({ id: r.id, label: r.label }))} onChange={changeRange} />}
        </header>
        {!online && <><StateView state={{ kind: 'offline', last_sync_at: lastOnline.current }}>{null}</StateView><div className="banner" role="status">{t('state.offline.local')}</div></>}
        <ConsentBanner status={consent} nav={nav} />
        {paused && <div className="banner warn" role="status">{t('shell.paused_banner')}</div>}
        {!paused && cfg?.startup_errors?.map((e: string) => <div key={e} className="banner warn" role="status">{e}</div>)}
        {sys && !sys.database.ok && <div className="banner warn" role="alert">{t('shell.db_problem', { detail: sys.database.detail, place: sys.database.recovered_from ?? t('shell.db_original') })}</div>}
        <main className="content" id="main-content" tabIndex={-1} key={route.page + (route.params.id ?? '')}>{page}</main>
        <ReasonHost />
        <GateModal />
        <RedactionToast />
        <CommandPalette open={paletteOpen} items={palette} onClose={() => setPaletteOpen(false)} />
        <ShortcutSheet open={helpOpen} onClose={() => setHelpOpen(false)} extra={route.page === 'approvals' ? [{ title: t('shell.approval_inbox'), shortcuts: INBOX_SHORTCUTS }] : []} />
      </div>
    </div>
  );
}
