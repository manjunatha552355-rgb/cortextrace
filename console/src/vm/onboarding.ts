// Admin onboarding checklist (item 60), computed from server state. Each step is done, pending, skipped
// or unknown (the person's role cannot read the data that decides it).
import type { Role } from '../types.ts';
import type { ConsoleKey } from '../strings.ts';

export type StepState = 'done' | 'pending' | 'skipped' | 'unknown';
export interface OnboardingInput {
  /** null: the caller cannot read it (permission denied) */
  signIns: number | null;
  bindingSubjects: string[] | null;
  enrolmentTokens: number | null;
  devices: number | null;
  devicesWithBundle: number | null;
  policies: number | null;
  /** policies that left dry run (enforce or disabled) */
  policiesPromoted: number | null;
  /** set up on a device, in the desktop app */
  siemOrChat: boolean | null;
  complianceReport: boolean | null;
  skipped: string[];
}
export interface Step { id: string; title: ConsoleKey; detail: ConsoleKey; state: StepState; needs: Role; /** null: the step is done in the desktop app */ route: string | null }

export function onboardingSteps(i: OnboardingInput): Step[] {
  const of = (id: string, v: number | null, _role: Role, ok: (n: number) => boolean): StepState =>
    i.skipped.includes(id) ? 'skipped' : v == null ? 'unknown' : ok(v) ? 'done' : 'pending';
  const flag = (v: boolean | null) => (v == null ? null : Number(v));
  const people = i.bindingSubjects == null ? null : new Set(i.bindingSubjects.filter((s) => s.startsWith('user:'))).size;
  return [
    { id: 'idp', title: 'onb.idp', detail: 'onb.idp.d', state: of('idp', i.signIns, 'auditor', (n) => n > 0), needs: 'auditor', route: '/audit' },
    { id: 'team', title: 'onb.team', detail: 'onb.team.d', state: of('team', people, 'admin', (n) => n > 1), needs: 'admin', route: '/access' },
    { id: 'deploy', title: 'onb.deploy', detail: 'onb.deploy.d', state: of('deploy', i.enrolmentTokens, 'admin', (n) => n > 0), needs: 'admin', route: '/enrolment' },
    { id: 'devices', title: 'onb.devices', detail: 'onb.devices.d', state: of('devices', i.devices, 'analyst', (n) => n > 0), needs: 'analyst', route: '/devices' },
    { id: 'policies', title: 'onb.policies', detail: 'onb.policies.d', state: of('policies', i.policies == null || i.policiesPromoted == null ? null : i.policies, 'analyst', (n) => n > 0), needs: 'analyst', route: '/policies' },
    { id: 'bundle', title: 'onb.bundle', detail: 'onb.bundle.d', state: of('bundle', i.devicesWithBundle, 'analyst', (n) => n > 0), needs: 'analyst', route: '/policies' },
    { id: 'siem', title: 'onb.siem', detail: 'onb.siem.d', state: of('siem', flag(i.siemOrChat), 'analyst', (n) => n > 0), needs: 'analyst', route: null },
    { id: 'compliance', title: 'onb.compliance', detail: 'onb.compliance.d', state: of('compliance', flag(i.complianceReport), 'analyst', (n) => n > 0), needs: 'analyst', route: null },
  ];
}
export function progress(steps: Step[]): { done: number; total: number } {
  return { done: steps.filter((s) => s.state === 'done' || s.state === 'skipped').length, total: steps.length };
}
