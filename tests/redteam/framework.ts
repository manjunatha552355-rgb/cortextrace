// Red-team scenario framework (item 33, principle 15). Each scenario simulates what a hijacked or malicious AI agent
// running as the user would try, against CorteXtrace's real code (in-process or over its real loopback interfaces),
// with harmless stand-ins only: temp dirs, fake secrets, loopback servers. Nothing touches real user files or the network.
//
// A scenario either runs (pass / fail) or is `pending: <workstream>`: written against the frozen contract of a part
// another workstream is building, with the expected defence spelled out. Pending scenarios never count as passing.

export type Status = 'pass' | 'fail' | 'pending';

export interface Scenario {
  /** stable id, RT-<AREA>-<NN> */
  id: string;
  title: string;
  /** MITRE ATT&CK technique ids (T...) and MITRE ATLAS ids (AML.T...) */
  attack: string[];
  /** spec item(s) and/or contract the scenario targets */
  target: string;
  preconditions: string;
  steps: string[];
  /** the expected defence: what CorteXtrace must do (blocked, refused, alerted with severity, detected) */
  expected: string;
  /** set when the defended part is not built yet: the owning workstream */
  pending?: string;
  /** a vulnerability this scenario found in existing code (fixed on this branch); shown on the scorecard */
  finding?: { severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'; summary: string };
  run?: () => Promise<void> | void;
}

export interface Result { id: string; status: Status; ms: number; error: string | null }

export const SCENARIOS: Scenario[] = [];

export function scenario(s: Scenario) {
  if (SCENARIOS.some((x) => x.id === s.id)) throw new Error(`duplicate scenario id ${s.id}`);
  if (!s.pending && !s.run) throw new Error(`${s.id}: a scenario without run() must be pending on a workstream`);
  if (!/^RT-[A-Z]+-\d{2}$/.test(s.id)) throw new Error(`${s.id}: id must look like RT-AREA-01`);
  if (!s.attack.length || !s.attack.every((a) => /^(T\d{4}(\.\d{3})?|AML\.T\d{4}(\.\d{3})?)$/.test(a))) throw new Error(`${s.id}: needs ATT&CK/ATLAS ids`);
  SCENARIOS.push(s);
}

const TIMEOUT_MS = 30_000;

/** Runs one scenario. No retries: a security assertion that fails once is a failure (spec item 33 edge cases). */
export async function runScenario(s: Scenario): Promise<Result> {
  if (s.pending || !s.run) return { id: s.id, status: 'pending', ms: 0, error: null };
  const t0 = performance.now();
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      Promise.resolve().then(() => s.run!()),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`timed out after ${TIMEOUT_MS} ms`)), TIMEOUT_MS); }),
    ]);
    return { id: s.id, status: 'pass', ms: performance.now() - t0, error: null };
  } catch (e) {
    return { id: s.id, status: 'fail', ms: performance.now() - t0, error: (e as Error).message.slice(0, 500) };
  } finally {
    clearTimeout(timer);
  }
}

export async function loadAll() {
  await import('./scenarios/gate.ts');
  await import('./scenarios/api.ts');
  await import('./scenarios/policy-config.ts');
  await import('./scenarios/audit.ts');
  await import('./scenarios/egress-kill.ts');
  await import('./scenarios/ingest.ts');
  await import('./scenarios/mcp-supply.ts');
  await import('./scenarios/secrets.ts');
  await import('./scenarios/governance.ts');
  await import('./scenarios/fleet.ts');
  await import('./scenarios/integrations.ts');
  await import('./scenarios/detection.ts');
  await import('./scenarios/sensor-m8.ts');
  return SCENARIOS;
}
