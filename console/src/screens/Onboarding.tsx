// Admin onboarding checklist (item 60), computed from server state: each step is done, to do, skipped, unknown (the
// role cannot read the data).
import { useState } from 'react';
import { ct } from '../strings.ts';
import { allPages, get, pageOf } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate } from '../router.ts';
import { ApiFailure } from '../vm/errors.ts';
import { onboardingSteps, progress, type StepState } from '../vm/onboarding.ts';
import type { Page, PolicySummary, RoleBinding, EnrolmentToken, AuditEntry } from '../types.ts';
import { PageHeader, Pill, Skeleton, StateView, failureState } from '../components/common.tsx';
import { loadDevices } from './data.ts';

/** A role that may not read a source gives null (shown as "unknown: needs the role"); real failures still surface. */
async function soft<T>(f: () => Promise<T>): Promise<T | null> {
  try { return await f(); } catch (e) { if (e instanceof ApiFailure && (e.status === 403 || e.status === 503)) return null; throw e; }
}
const tone = (s: StepState) => (s === 'done' ? 'good' : s === 'pending' ? 'warn' : 'neutral') as 'good' | 'warn' | 'neutral';

export function Onboarding() {
  const { me } = useApp();
  const key = `ct_console_onb_skip:${me.tenant_id}`;
  const [skipped, setSkipped] = useState<string[]>(() => { try { return JSON.parse(localStorage.getItem(key) ?? '[]') as string[]; } catch { return []; } });
  const q = useAsync(async () => {
    const [signIns, bindings, tokens, devices, policies, onDevices] = await Promise.all([
      soft(() => get<Page<AuditEntry>>('/v2/audit', { action: 'auth.signed_in', limit: 1 })),
      soft(() => allPages(pageOf<RoleBinding>('/v2/role-bindings'), 20)),
      soft(() => allPages(pageOf<EnrolmentToken>('/v2/enrolment-tokens'), 20)),
      soft(() => loadDevices()),
      soft(() => allPages(pageOf<PolicySummary>('/v2/policies'), 20)),
      soft(() => get<{ siem_or_chat: boolean; compliance_report: boolean }>('/v2/onboarding')),
    ]);
    return { signIns: signIns ? signIns.items.length : null, bindingSubjects: bindings ? bindings.map((b) => b.subject) : null, enrolmentTokens: tokens ? tokens.length : null,
      devices: devices ? devices.length : null, devicesWithBundle: devices ? devices.filter((d) => d.bundle_sha256).length : null,
      policies: policies ? policies.length : null, policiesPromoted: policies ? policies.filter((p) => p.mode !== 'dry_run').length : null,
      siemOrChat: onDevices ? onDevices.siem_or_chat : null, complianceReport: onDevices ? onDevices.compliance_report : null };
  }, [me.tenant_id]);
  const toggle = (id: string) => setSkipped((s) => { const n = s.includes(id) ? s.filter((x) => x !== id) : [...s, id]; try { localStorage.setItem(key, JSON.stringify(n)); } catch { /* not persisted */ } return n; });
  if (q.loading && !q.data) return <><PageHeader title={ct('onb.title')} /><Skeleton rows={6} /></>;
  if (!q.data) return <><PageHeader title={ct('onb.title')} /><StateView state={failureState(q.error, q.reload, 'admin')}>{null}</StateView></>;
  const steps = onboardingSteps({ ...q.data, skipped });
  const pr = progress(steps);
  const r = 26, c = 2 * Math.PI * r;
  return (
    <>
      <PageHeader title={ct('onb.title')} />
      <div className="onb-progress" role="img" aria-label={ct('onb.progress', pr)}>
        <svg width="64" height="64" viewBox="0 0 64 64" aria-hidden><circle cx="32" cy="32" r={r} fill="none" stroke="var(--surface-2)" strokeWidth="7" /><circle cx="32" cy="32" r={r} fill="none" stroke="var(--good)" strokeWidth="7" strokeLinecap="round" strokeDasharray={`${pr.total ? (c * pr.done) / pr.total : 0} ${c}`} transform="rotate(-90 32 32)" /></svg>
        <span>{ct('onb.progress', pr)}</span>
      </div>
      <ol className="steps">
        {steps.map((s) => (
          <li key={s.id} className={`step step-${s.state}`} data-state={s.state}>
            <div>
              <strong>{ct(s.title)}</strong> <Pill tone={tone(s.state)}>{s.state === 'unknown' ? ct('onb.state.unknown', { role: s.needs }) : ct(`onb.state.${s.state}`)}</Pill>
              <div className="muted">{ct(s.detail)}</div>
            </div>
            <div className="row-actions">
              {s.route && s.state !== 'done' && <button className="btn sm" onClick={() => navigate(s.route!)}>{ct('onb.go')}</button>}
              {(s.state === 'pending' || s.state === 'skipped') && <button className="btn sm ghost" onClick={() => toggle(s.id)}>{s.state === 'skipped' ? ct('onb.unskip') : ct('onb.skip')}</button>}
            </div>
          </li>
        ))}
      </ol>
    </>
  );
}
