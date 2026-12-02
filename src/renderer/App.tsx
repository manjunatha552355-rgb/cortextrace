import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { invoke, useQuery, RANGES, type RangeId } from './lib.ts';
import { Icon, Logo, Segmented, ReasonHost, mutate } from './ui.tsx';
import { AuditPage } from './pages/audit.tsx';
import { GateModal, ApprovalsPage, DecisionsPage, GatePoliciesPage, NetworkControlPage } from './pages/gate.tsx';
import { OverviewPage, LivePage } from './pages/overview.tsx';
import { McpToolsPage, PackagesPage, ClassificationPage, AiProvidersPage, ThreatIntelPage } from './pages/supply.tsx';
import { AgentsPage, SessionsPage, SessionDetailPage } from './pages/agents.tsx';
import { ThreatsPage, PoliciesPage } from './pages/threats.tsx';
import { TimelinePage, ExplorerPage, ProcessesPage, EXPLORERS } from './pages/explore.tsx';
import { GraphPage } from './pages/graph.tsx';
import { AnalyticsPage, HealthPage } from './pages/analytics.tsx';
import { SettingsPage, Onboarding } from './pages/settings.tsx';
import { CanariesPage, UsagePage, SandboxPage, UpdatesPage, BrowserPage, BehaviourPage } from './pages/advanced.tsx';
import { SecretsPage, RedactionToast } from './pages/secrets.tsx';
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

const NAV: { group: string; items: { id: string; label: string; icon: string }[] }[] = [
  { group: 'Monitor', items: [
    { id: 'overview', label: 'Overview', icon: 'overview' }, { id: 'live', label: 'Live Activity', icon: 'live' },
    { id: 'threats', label: 'Threats', icon: 'threats' }, { id: 'timeline', label: 'Timeline', icon: 'timeline' },
  ] },
  { group: 'Inventory', items: [
    { id: 'agents', label: 'Agents', icon: 'agents' }, { id: 'sessions', label: 'Sessions', icon: 'sessions' },
    { id: 'graph', label: 'Relationships', icon: 'graph' }, { id: 'processes', label: 'Processes', icon: 'processes' },
  ] },
  { group: 'Activity', items: [
    { id: 'commands', label: 'Commands', icon: 'commands' }, { id: 'files', label: 'Files', icon: 'files' },
    { id: 'tools', label: 'Tools', icon: 'tools' }, { id: 'network', label: 'Network', icon: 'network' }, { id: 'mcp', label: 'MCP', icon: 'mcp' },
  ] },
  { group: 'Control', items: [
    { id: 'approvals', label: 'Approvals', icon: 'approvals' }, { id: 'decisions', label: 'Gate Decisions', icon: 'gate' },
    { id: 'secrets', label: 'Secrets', icon: 'audit' }, { id: 'gate-policies', label: 'Gate Policies', icon: 'policies' }, { id: 'network-control', label: 'Egress Control', icon: 'network' },
  ] },
  { group: 'Supply chain', items: [
    { id: 'mcp-tools', label: 'MCP and Tools', icon: 'mcp' }, { id: 'packages', label: 'Packages', icon: 'files' },
    { id: 'classification', label: 'Classification', icon: 'audit' }, { id: 'ai-providers', label: 'AI Providers', icon: 'network' }, { id: 'threat-intel', label: 'Threat Intel', icon: 'threats' },
  ] },
  { group: 'Security', items: [
    { id: 'posture', label: 'Posture', icon: 'overview' }, { id: 'rules', label: 'Rules and Coverage', icon: 'policies' }, { id: 'identity', label: 'Identity', icon: 'agents' },
    { id: 'ai-inventory', label: 'AI Inventory', icon: 'tools' },
  ] },
  { group: 'Integrations', items: [
    { id: 'notifications', label: 'Notifications', icon: 'approvals' }, { id: 'siem', label: 'SIEM Export', icon: 'network' }, { id: 'connectors', label: 'Connectors', icon: 'mcp' },
  ] },
  { group: 'Safety nets', items: [
    { id: 'canaries', label: 'Canaries', icon: 'threats' }, { id: 'sandbox', label: 'Sandbox', icon: 'gate' }, { id: 'usage', label: 'Usage and cost', icon: 'analytics' },
    { id: 'behaviour', label: 'Normal behaviour', icon: 'analytics' }, { id: 'browser', label: 'Sensitive sites', icon: 'network' },
  ] },
  { group: 'Manage', items: [
    { id: 'policies', label: 'Policies', icon: 'policies' }, { id: 'analytics', label: 'Analytics', icon: 'analytics' },
    { id: 'health', label: 'System Health', icon: 'health' }, { id: 'updates', label: 'Updates', icon: 'health' }, { id: 'consent', label: 'Consent', icon: 'approvals' }, { id: 'escalations', label: 'Escalations', icon: 'threats' }, { id: 'audit', label: 'Audit Log', icon: 'audit' }, { id: 'settings', label: 'Settings', icon: 'settings' },
  ] },
];
const TITLES = Object.fromEntries(NAV.flatMap((g) => g.items.map((i) => [i.id, i.label])));

function parseHash(): Route {
  const [page = 'overview', query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  return { page: page || 'overview', params: Object.fromEntries(new URLSearchParams(query)) };
}

export function App() {
  const [route, setRoute] = useState<Route>(parseHash);
  const [range, setRange] = useState<RangeId>(() => (localStorage.getItem('range') as RangeId) || '24h');
  const [now, setNow] = useState(Date.now());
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

  useEffect(() => {
    const theme = cfg?.config?.ui?.theme;
    if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
    else delete document.documentElement.dataset.theme;
  }, [cfg?.config?.ui?.theme]);

  const nav = useCallback((page: string, params: Record<string, string> = {}) => {
    const q = new URLSearchParams(params).toString();
    location.hash = `#/${page}${q ? `?${q}` : ''}`;
  }, []);

  const changeRange = (r: RangeId) => { setRange(r); localStorage.setItem('range', r); };
  const to = now + 1000;
  const from = to - RANGES.find((r) => r.id === range)!.ms;

  if (cfg && !cfg.config.ui.onboarded) {
    return <><ReasonHost /><Onboarding cfg={cfg} done={async () => {
      await invoke('config.update', { patch: { ui: { onboarded: true } } });
      // Personal mode (v1): the notice is acknowledged once at onboarding for the record; it never gates collection.
      if (consent?.needs_prompt && !consent.blocking) await invoke('consent.give', { choices: { [consent.notice.items[0].id]: true }, notice_version: consent.notice.version }).catch(() => undefined);
      await refetchCfg(); await refetchConsent();
    }} /></>;
  }

  // Item 76: on managed devices nothing is collected and nothing else is shown until the notice is answered.
  if (consent?.needs_prompt && consent.blocking && !deferred) return <><ReasonHost /><ConsentScreen status={consent} onAnswered={() => { setDeferred(true); void refetchConsent(); }} /></>;

  const paused = cfg?.config?.monitoring?.paused;
  const degraded = sys && (sys.collectors.some((c: any) => c.state === 'degraded') || !sys.database.ok || cfg?.startup_errors?.length);
  const props: PageProps = { route, nav, range, from, to };
  let page: ReactNode;
  const explorer = EXPLORERS[route.page];
  switch (route.page) {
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
    default: page = explorer ? <ExplorerPage {...props} kind={route.page} /> : <OverviewPage {...props} />;
  }
  const showRange = !['settings', 'policies', 'health', 'processes', 'agents', 'audit', 'approvals', 'decisions', 'gate-policies', 'network-control', 'canaries', 'sandbox', 'updates', 'browser', 'behaviour', 'mcp-tools', 'packages', 'classification', 'ai-providers', 'threat-intel', 'secrets', 'consent', 'escalations', 'posture', 'rules', 'identity', 'ai-inventory', 'notifications', 'siem', 'connectors'].includes(route.page) && !(route.page === 'sessions' && route.params.id);

  return (
    <div className="app">
      <nav className="sidebar" aria-label="Main">
        <div className="brand"><Logo /> Cortextrace</div>
        <div className="nav">
          {NAV.map((g) => (
            <div key={g.group}>
              <div className="nav-group">{g.group}</div>
              {g.items.map((it) => (
                <button key={it.id} aria-current={route.page === it.id ? 'page' : undefined} onClick={() => nav(it.id)}>
                  <Icon name={it.icon} />{it.label}
                  {it.id === 'threats' && !!openAlerts?.length && <span className="count" aria-label={`${openAlerts.length} open alerts`}>{openAlerts.length}</span>}
                </button>
              ))}
            </div>
          ))}
        </div>
        <div className="sidebar-foot">
          <div className="status-line" role="status">
            <span className={`dot ${paused ? 'paused' : degraded ? 'degraded' : ''}`} />
            {paused ? 'Monitoring paused' : degraded ? 'Running degraded' : 'Monitoring active'}
          </div>
          <button className="btn sm" onClick={async () => { await mutate('config.update', { patch: { monitoring: { paused: !paused } } }); await refetchCfg(); }}>
            {paused ? 'Resume monitoring' : 'Pause monitoring'}
          </button>
        </div>
      </nav>
      <div className="main">
        <header className="topbar">
          <h1>{route.page === 'sessions' && route.params.id ? <><span className="crumb" role="link" onClick={() => nav('sessions')}>Sessions /</span> Session</> : TITLES[route.page] ?? 'Overview'}</h1>
          <div className="spacer" />
          {cfg?.config?.mode?.air_gapped && <span className="badge" data-testid="air-gapped-badge"><Icon name="health" size={12} /> Air-gapped</span>}
          {showRange && <Segmented label="Time range" value={range} options={RANGES.map((r) => ({ id: r.id, label: r.label }))} onChange={changeRange} />}
        </header>
        <ConsentBanner status={consent} nav={nav} />
        {paused && <div className="banner warn">Monitoring is paused. Collectors, hooks and OTLP ingestion are discarding events until you resume.</div>}
        {!paused && cfg?.startup_errors?.map((e: string) => <div key={e} className="banner warn">{e}</div>)}
        {sys && !sys.database.ok && <div className="banner warn">Database integrity problem detected ({sys.database.detail}). A fresh database is in use; the damaged file was preserved at {sys.database.recovered_from ?? 'its original location'}.</div>}
        <main className="content" key={route.page + (route.params.id ?? '')}>{page}</main>
        <ReasonHost />
        <GateModal />
        <RedactionToast />
      </div>
    </div>
  );
}
