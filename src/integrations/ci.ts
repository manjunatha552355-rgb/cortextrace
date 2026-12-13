// Item 22: coverage for CI runners, containers and Kubernetes. Pieces that can be unit-tested here:
//  - the CI wrapper (`cortextrace ci -- <command>`): runs the command through the egress proxy, flushes with a hard cap,
//    uploads events, and fails the job when the gate denied something (ci.fail_on_deny);
//  - workload identity: CI provider OIDC (GitHub Actions, GitLab) to a short-lived ingest credential, mapped to repo and run;
//  - the Kubernetes admission review logic (label pods running known agents, deny blocked images and MCP servers);
//  - the Docker event parser used by the host watcher.
// No long-lived ingest keys exist anywhere in this flow.
import { createHmac } from 'node:crypto';
import { randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:https';
import { gzipSync } from 'node:zlib';
import { spawn } from 'node:child_process';
import type { DatabaseSync } from 'node:sqlite';
import type { Engine } from '../core/engine.ts';
import { b64url, json, safeEqual, verifyJwtRS256, type Fetch } from './net.ts';

export type CiProvider = 'github' | 'gitlab' | 'kubernetes' | 'generic';
export interface CiIdentity { provider: CiProvider; repo: string | null; run_id: string | null; job_url: string | null; workload_id: string }

export function ciIdentity(env: Record<string, string | undefined>): CiIdentity {
  if (env.GITHUB_ACTIONS === 'true') {
    const run = env.GITHUB_RUN_ID ?? null;
    return { provider: 'github', repo: env.GITHUB_REPOSITORY ?? null, run_id: run, job_url: env.GITHUB_SERVER_URL && env.GITHUB_REPOSITORY && run ? `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${run}` : null, workload_id: `github:${env.GITHUB_REPOSITORY}:${run}:${env.GITHUB_JOB ?? ''}` };
  }
  if (env.GITLAB_CI === 'true') {
    return { provider: 'gitlab', repo: env.CI_PROJECT_PATH ?? null, run_id: env.CI_JOB_ID ?? null, job_url: env.CI_JOB_URL ?? null, workload_id: `gitlab:${env.CI_PROJECT_PATH}:${env.CI_JOB_ID}` };
  }
  return { provider: 'generic', repo: null, run_id: null, job_url: null, workload_id: `generic:${env.HOSTNAME ?? 'runner'}:${process.pid}` };
}

/** The runner's own OIDC token: GitHub through the Actions token endpoint, GitLab through an `id_tokens` variable. */
export async function requestOidcToken(fetchFn: Fetch, env: Record<string, string | undefined>, audience: string): Promise<string | null> {
  if (env.ACTIONS_ID_TOKEN_REQUEST_URL && env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) {
    const r = await json(fetchFn, `${env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${encodeURIComponent(audience)}`, { headers: { authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` } });
    return typeof r.value === 'string' ? r.value : null;
  }
  return env.CORTEXTRACE_OIDC_TOKEN ?? null;
}

// ---------- server side: OIDC to short-lived ingest credential ----------
export const OIDC_ISSUERS = { github: 'https://token.actions.githubusercontent.com' } as const;
/** `repo` is the repository, or `namespace/service-account` for Kubernetes */
export interface Workload { provider: CiProvider; repo: string; run_id: string | null; sub: string; tenant_id?: string }
export interface ExchangeConfig {
  secret: Buffer | string; audience: string; gitlab_issuers?: string[]; kubernetes_issuers?: string[];
  /** repo or namespace scopes (globs such as acme/*); empty = refuse everything (fail closed) */
  allowed_repos: string[]; jwks: (issuer: string) => Promise<{ keys: any[] }>; now?: () => number; ttl_s?: number;
  /** fleet server: the tenant an enrolled repository belongs to; null refuses the exchange */
  tenant_of?: (repo: string) => Promise<string | null>;
}
export const globRe = (p: string) => new RegExp(`^${p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^]*')}$`);

/** POST /v2/ci/token-exchange: verifies the CI provider's OIDC token and issues a 15-minute ingest credential scoped to the repo. */
export async function tokenExchange(body: { provider: CiProvider; token: string }, c: ExchangeConfig): Promise<{ ingest_token: string; expires_in: number; workload: Workload } | { error: string; status: number }> {
  const issuers = body.provider === 'github' ? [OIDC_ISSUERS.github] : body.provider === 'gitlab' ? c.gitlab_issuers ?? [] : body.provider === 'kubernetes' ? c.kubernetes_issuers ?? [] : [];
  if (!issuers.length) return { error: 'provider not enabled', status: 400 };
  let claims: Record<string, any> | null = null;
  let unreachable: unknown = null;
  for (const iss of issuers) {
    try { claims = verifyJwtRS256(body.token, await c.jwks(iss), { issuers: [iss], audience: c.audience, now: c.now?.() }); } catch (e) { unreachable = e; }
    if (claims) break;
  }
  if (!claims && unreachable) throw unreachable; // the provider's keys could not be read: not the token's fault
  if (!claims) return { error: 'token verification failed', status: 401 };
  const k8s = claims['kubernetes.io'];
  const repo = String(body.provider === 'github' ? claims.repository ?? '' : body.provider === 'gitlab' ? claims.project_path ?? '' : k8s?.namespace && k8s.serviceaccount?.name ? `${k8s.namespace}/${k8s.serviceaccount.name}` : '');
  if (!repo) return { error: 'token carries no repository', status: 401 };
  if (!c.allowed_repos.some((p) => globRe(p).test(repo))) return { error: 'repository is not enrolled', status: 403 };
  const w: Workload = { provider: body.provider, repo, run_id: String(claims.run_id ?? claims.pipeline_id ?? k8s?.pod?.name ?? '') || null, sub: String(claims.sub ?? '') };
  if (c.tenant_of) {
    const tenant = await c.tenant_of(repo);
    if (!tenant) return { error: 'repository is not mapped to a tenant', status: 403 };
    w.tenant_id = tenant;
  }
  const ttl = c.ttl_s ?? 900;
  return { ingest_token: issueIngestToken(c.secret, w, ttl, c.now?.() ?? Date.now()), expires_in: ttl, workload: w };
}
export function issueIngestToken(secret: Buffer | string, w: Workload, ttlS: number, now = Date.now()): string {
  const p = b64url(JSON.stringify({ ...w, exp: Math.floor(now / 1000) + ttlS }));
  return `ct1.${p}.${createHmac('sha256', secret).update(p).digest('base64url')}`;
}
export function verifyIngestToken(secret: Buffer | string, token: string, now = Date.now()): (Workload & { exp: number }) | null {
  const [v, p, sig] = token.split('.');
  if (v !== 'ct1' || !p || !sig) return null;
  // Compare the canonical base64url text, not decoded bytes: the decoder ignores the unused low bits of the last character,
  // so several strings decode to one signature and an altered token could still verify (one in 1024 for a 2-char edit).
  if (!safeEqual(sig, createHmac('sha256', secret).update(p).digest('base64url'))) return null;
  try { const c = JSON.parse(Buffer.from(p, 'base64url').toString('utf8')); return typeof c.exp === 'number' && c.exp * 1000 > now ? c : null; } catch { return null; }
}

// ---------- workloads ----------
export interface WorkloadRow { workload_id: string; kind: 'ci_job' | 'container' | 'pod'; provider: string; repo: string | null; namespace: string | null; image_digest: string | null; run_id: string | null }
export function noteWorkload(db: DatabaseSync, w: WorkloadRow, now = Date.now()) {
  db.prepare(`INSERT INTO wse_workloads (workload_id,kind,provider,repo,namespace,image_digest,run_id,started_at,last_seen) VALUES (?,?,?,?,?,?,?,?,?)
    ON CONFLICT(workload_id) DO UPDATE SET last_seen = excluded.last_seen, image_digest = COALESCE(excluded.image_digest, wse_workloads.image_digest)`).run(w.workload_id, w.kind, w.provider, w.repo, w.namespace, w.image_digest, w.run_id, now, now);
}
export function listWorkloads(db: DatabaseSync, kind?: string) {
  return db.prepare(`SELECT * FROM wse_workloads ${kind ? 'WHERE kind = ?' : ''} ORDER BY last_seen DESC LIMIT 500`).all(...(kind ? [kind] : []));
}

// ---------- the CI wrapper ----------
const UPLOAD_BATCH = 500;
export interface CiRun { exit_code: number; child_exit_code: number; denied: number; session_id: string; flushed: boolean; uploaded: number; /** why events were not (all) uploaded; the job result does not depend on it */ upload_error: string | null; workload: CiIdentity }
export async function runCi(o: {
  engine: Engine; command: string[]; env?: Record<string, string | undefined>; agent?: string; fetch?: Fetch; serverUrl?: string | null;
  stdio?: 'inherit' | 'ignore'; failOnDeny?: boolean; flushTimeoutS?: number;
}): Promise<CiRun> {
  const e = o.engine; const env = o.env ?? process.env;
  const cfg = e.cfg();
  const wl = ciIdentity(env);
  const started = Date.now();
  noteWorkload(e.store.db, { workload_id: wl.workload_id, kind: 'ci_job', provider: wl.provider, repo: wl.repo, namespace: null, image_digest: null, run_id: wl.run_id });
  const sess = e.openProxySession(o.agent ?? 'ci');
  const u = new URL(sess.proxy); u.username = 'cortextrace'; u.password = sess.token;
  const proxy = u.toString().replace(/\/$/, '');
  const child = spawn(o.command[0]!, o.command.slice(1), {
    stdio: o.stdio ?? 'inherit', shell: process.platform === 'win32' && /^(?:npm|npx|pnpm|yarn)$|\.(?:cmd|bat)$/i.test(o.command[0]!), // only .cmd shims need a shell on Windows; a shell would mangle other arguments
   
    env: { ...env, HTTPS_PROXY: proxy, HTTP_PROXY: proxy, https_proxy: proxy, http_proxy: proxy, NO_PROXY: 'localhost,127.0.0.1,::1', NODE_USE_ENV_PROXY: '1', CORTEXTRACE_SESSION_ID: sess.session_id } as NodeJS.ProcessEnv,
  });
  const childCode = await new Promise<number>((r) => { child.on('error', () => r(127)); child.on('exit', (c, s) => r(c ?? (s ? 1 : 0))); });
  e.closeProxySession(sess.session_id, sess.token);
  // ephemeral runners vanish after the job: flush before exit, with a hard cap
  const cap = (o.flushTimeoutS ?? cfg.ci.flush_timeout_s) * 1000;
  let flushed = true;
  await Promise.race([e.flush(), new Promise<void>((r) => setTimeout(() => { flushed = false; r(); }, cap).unref())]);
  const denied = Number((e.store.db.prepare(`SELECT COUNT(*) n FROM gate_decisions WHERE ts >= ? AND decision = 'deny'`).get(started) as { n: number }).n);
  let uploaded = 0;
  let uploadError: string | null = null;
  if (o.serverUrl && o.fetch) {
    // the job must not fail because the server was unreachable, but it must say so
    try {
      const audience = new URL(o.serverUrl).origin;
      const token = await requestOidcToken(o.fetch, env, audience);
      if (!token) throw new Error('this runner has no OIDC token (GitHub: permissions id-token: write; GitLab: id_tokens)');
      const ex = await json(o.fetch, new URL('/v2/ci/token-exchange', o.serverUrl).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ provider: wl.provider, id_token: token, audience }), timeoutMs: 5000 });
      const evs = e.store.queryEvents({ from: started, limit: 5000, order: 'asc' });
      for (let i = 0; i < evs.length; i += UPLOAD_BATCH) {
        const batch_id = randomBytes(16).toString('hex');
        const r = await json(o.fetch, new URL('/v2/ingest/events', o.serverUrl).toString(), { method: 'POST', headers: { 'content-type': 'application/json', 'content-encoding': 'gzip', 'idempotency-key': batch_id, authorization: `Bearer ${ex.access_token}` },
          body: new Uint8Array(gzipSync(JSON.stringify({ batch_id, device_seq: i / UPLOAD_BATCH + 1, events: evs.slice(i, i + UPLOAD_BATCH) }))), timeoutMs: 8000 });
        uploaded += r.accepted + r.duplicates;
        if (r.rejected.length) uploadError = `${r.rejected.length} events refused (${r.rejected[0].code})`;
      }
    } catch (err) { uploadError = (err as Error).message; }
  }
  const failOnDeny = o.failOnDeny ?? cfg.ci.fail_on_deny;
  return { exit_code: childCode !== 0 ? childCode : failOnDeny && denied > 0 ? 3 : 0, child_exit_code: childCode, denied, session_id: sess.session_id, flushed, uploaded, upload_error: uploadError, workload: wl };
}

// ---------- containers and Kubernetes ----------
const AGENT_HINTS: [RegExp, string][] = [[/claude/i, 'claude-code'], [/codex/i, 'codex'], [/aider/i, 'aider'], [/cursor/i, 'cursor'], [/gemini/i, 'gemini-cli'], [/opencode|open-code/i, 'opencode'], [/cline|continue-dev|goose|openhands/i, 'agent']];
export function agentFrom(text: string): string | null { return AGENT_HINTS.find(([re]) => re.test(text))?.[1] ?? null; }

/** One line of `docker events --format '{{json .}}'`: starts of containers become workloads. */
export function parseDockerEvent(line: string): WorkloadRow | null {
  try {
    const j = JSON.parse(line);
    if (j.Type !== 'container' || !['start', 'create'].includes(j.Action ?? j.status)) return null;
    const a = j.Actor?.Attributes ?? {};
    return { workload_id: `container:${String(j.Actor?.ID ?? j.id).slice(0, 12)}`, kind: 'container', provider: 'docker', repo: a['com.docker.compose.project'] ?? null, namespace: null, image_digest: String(j.from ?? a.image ?? '').includes('@sha256:') ? String(j.from ?? a.image).split('@')[1]! : null, run_id: null };
  } catch { return null; }
}

export interface AdmissionConfig { blocked_images: string[]; blocked_mcp: string[]; namespaceLabels: Record<string, string> }
/**
 * Kubernetes validating and mutating admission: labels pods that run known agents, denies pods using blocked images or MCP
 * servers. Fails closed only for namespaces labelled cortextrace/enforce=true; everywhere else an internal error allows the pod.
 */
export function admissionReview(review: any, c: AdmissionConfig) {
  const uid = String(review?.request?.uid ?? '');
  const enforce = c.namespaceLabels['cortextrace/enforce'] === 'true';
  const respond = (allowed: boolean, message?: string, patch?: unknown[]) => ({ apiVersion: 'admission.k8s.io/v1', kind: 'AdmissionReview', response: { uid, allowed, ...(message ? { status: { code: allowed ? 200 : 403, message } } : {}), ...(patch ? { patchType: 'JSONPatch', patch: Buffer.from(JSON.stringify(patch)).toString('base64') } : {}) } });
  try {
    const pod = review.request.object;
    const containers: any[] = [...(pod.spec?.containers ?? []), ...(pod.spec?.initContainers ?? [])];
    const images = containers.map((x) => String(x.image ?? ''));
    const text = containers.map((x) => [x.image, ...(x.command ?? []), ...(x.args ?? []), ...(x.env ?? []).map((e: any) => `${e.name}=${e.value ?? ''}`)].join(' ')).join(' ');
    const bad = images.find((i) => c.blocked_images.some((p) => globRe(p).test(i)));
    if (bad) return respond(false, `image ${bad} is blocked by Cortextrace policy`);
    const mcp = c.blocked_mcp.find((m) => text.toLowerCase().includes(m.toLowerCase()));
    if (mcp) return respond(false, `MCP server ${mcp} is blocked by Cortextrace policy`);
    const agent = agentFrom(text);
    if (!agent) return respond(true);
    const labels = pod.metadata?.labels;
    return respond(true, undefined, labels ? [{ op: 'add', path: '/metadata/labels/cortextrace~1agent', value: agent }] : [{ op: 'add', path: '/metadata/labels', value: { 'cortextrace/agent': agent } }]);
  } catch (e) {
    return respond(!enforce, enforce ? `Cortextrace could not evaluate this pod: ${(e as Error).message}` : undefined);
  }
}

const ADMISSION_BODY_MAX = 4 * 1024 * 1024; // etcd refuses objects above 1.5 MB, so a real review is far smaller

/**
 * The webhook the API server calls (deploy/k8s/daemonset.yaml; `cortextrace admission`). `/label` only adds the agent label
 * and never refuses a pod. `/admit` is called for namespaces labelled cortextrace/enforce=true: it refuses blocked images and
 * MCP servers, and everything when the block list cannot be read. `lists` is read for every review, so a changed ConfigMap
 * needs no restart.
 */
export function admissionServer(o: { cert: string; key: string; lists: () => Pick<AdmissionConfig, 'blocked_images' | 'blocked_mcp'> }): Server {
  return createServer({ cert: o.cert, key: o.key, minVersion: 'TLSv1.2' }, (req, res) => {
    const send = (status: number, body: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.method === 'GET' && req.url === '/healthz') return send(200, { ok: true });
    const path = req.url?.split('?')[0]; // the API server adds ?timeout=
    if (req.method !== 'POST' || (path !== '/admit' && path !== '/label')) return send(404, { error: 'not found' });
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => { size += c.length; if (size > ADMISSION_BODY_MAX) { send(413, { error: 'too large' }); req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      if (res.writableEnded) return;
      let review: any;
      try { review = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return send(400, { error: 'not an AdmissionReview' }); }
      if (path === '/label') return send(200, admissionReview(review, { blocked_images: [], blocked_mcp: [], namespaceLabels: {} }));
      let lists;
      try { lists = o.lists(); } catch (e) { return send(500, { error: `block list: ${(e as Error).message}` }); } // failurePolicy: Fail refuses the pod
      const out = admissionReview(review, { ...lists, namespaceLabels: { 'cortextrace/enforce': 'true' } });
      delete out.response.patch; delete out.response.patchType; // a validating webhook may not change the pod
      send(200, out);
    });
  });
}
