// Item 42: model and LLM endpoint allowlists, with shadow-AI detection. Host-level decisions work for every proxied
// connection (the egress proxy tunnels HTTPS without interception); the model field can only be checked where a request
// body is visible (plain HTTP, SDK-reported actions, the `llm/check` API).
import { randomUUID } from 'node:crypto';
import type { Config } from '../core/config.ts';
import type { DataClass } from '../core/schema.ts';
import { globMatch } from '../detection/policy.ts';
import type { Store } from '../storage/db.ts';
import { labelRank } from './classify.ts';

export interface CatalogueEntry { provider: string; name: string; hosts: string[]; api: string; residency: string; local?: boolean }

export const LLM_CATALOGUE: CatalogueEntry[] = [
  { provider: 'openai', name: 'OpenAI', hosts: ['api.openai.com', 'chatgpt.com', '*.openai.com'], api: 'openai', residency: 'US by default; regional endpoints (eu.api.openai.com) for eligible projects' },
  { provider: 'anthropic', name: 'Anthropic', hosts: ['api.anthropic.com', '*.anthropic.com'], api: 'anthropic', residency: 'US by default; see Anthropic data residency options' },
  { provider: 'google', name: 'Google (Gemini, Vertex AI)', hosts: ['generativelanguage.googleapis.com', '*-aiplatform.googleapis.com', 'aiplatform.googleapis.com'], api: 'google', residency: 'Vertex AI endpoints are regional (the host prefix is the region)' },
  { provider: 'bedrock', name: 'AWS Bedrock', hosts: ['bedrock-runtime.*.amazonaws.com', 'bedrock.*.amazonaws.com', 'bedrock-agent-runtime.*.amazonaws.com'], api: 'bedrock', residency: 'region is part of the host name' },
  { provider: 'azure-openai', name: 'Azure OpenAI', hosts: ['*.openai.azure.com', '*.cognitiveservices.azure.com'], api: 'openai', residency: 'region is chosen per resource: map the resource host to its region' },
  { provider: 'mistral', name: 'Mistral', hosts: ['api.mistral.ai', '*.mistral.ai'], api: 'openai', residency: 'EU (France)' },
  { provider: 'groq', name: 'Groq', hosts: ['api.groq.com'], api: 'openai', residency: 'US' },
  { provider: 'together', name: 'Together AI', hosts: ['api.together.xyz', 'api.together.ai'], api: 'openai', residency: 'US' },
  { provider: 'openrouter', name: 'OpenRouter', hosts: ['openrouter.ai'], api: 'openai', residency: 'multi-model gateway: data goes to whichever upstream serves the model' },
  { provider: 'deepseek', name: 'DeepSeek', hosts: ['api.deepseek.com', '*.deepseek.com'], api: 'openai', residency: 'China' },
  { provider: 'cohere', name: 'Cohere', hosts: ['api.cohere.com', 'api.cohere.ai'], api: 'cohere', residency: 'US/Canada' },
  { provider: 'xai', name: 'xAI', hosts: ['api.x.ai'], api: 'openai', residency: 'US' },
  { provider: 'perplexity', name: 'Perplexity', hosts: ['api.perplexity.ai'], api: 'openai', residency: 'US' },
  { provider: 'huggingface', name: 'Hugging Face Inference', hosts: ['api-inference.huggingface.co', '*.endpoints.huggingface.cloud', 'router.huggingface.co'], api: 'openai', residency: 'depends on the endpoint' },
  { provider: 'ollama', name: 'Ollama (local)', hosts: ['localhost:11434', '127.0.0.1:11434'], api: 'ollama', residency: 'stays on this machine', local: true },
  { provider: 'lm-studio', name: 'LM Studio (local)', hosts: ['localhost:1234', '127.0.0.1:1234'], api: 'openai', residency: 'stays on this machine', local: true },
  { provider: 'llama-cpp', name: 'llama.cpp server (local)', hosts: ['localhost:8080', '127.0.0.1:8080'], api: 'openai', residency: 'stays on this machine', local: true },
];

export const ENDPOINT_STATUSES = ['approved', 'blocked', 'under_review'] as const;
export type EndpointStatus = (typeof ENDPOINT_STATUSES)[number];
export interface LlmEndpointRow { endpoint_id: string; provider: string; host_pattern: string; region: string | null; models: string[]; status: EndpointStatus; updated_at: number; updated_by: string }

/** Paths that mark an LLM API call (OpenAI-compatible, Anthropic, Gemini, Ollama, Bedrock, Cohere). */
export const LLM_PATH = /\/(?:v\d+\/)?(?:chat\/completions|completions|responses|embeddings|messages|generate|chat|api\/(?:chat|generate)|converse|invoke(?:-with-response-stream)?|model\/[^/]+\/(?:invoke|converse))(?:\?|$)|:(?:generateContent|streamGenerateContent|embedContent)\b/i;

const hostOnly = (h: string) => h.toLowerCase().replace(/:\d+$/, '');
export const localHost = (host: string) => /^(?:localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)(?::\d+)?$/i.test(host);

export interface LlmDecision { allowed: boolean; reason: string; provider: string | null; shadow: boolean; local: boolean }

export class LlmPolicy {
  private store: Store;
  private cfg: () => Config['llm'];
  constructor(store: Store, cfg: () => Config['llm']) { this.store = store; this.cfg = cfg; }

  rows(): LlmEndpointRow[] { return (this.store.db.prepare('SELECT * FROM llm_endpoints ORDER BY provider, host_pattern').all() as any[]).map((r) => ({ ...r, models: JSON.parse(r.models) })); }

  save(r: { endpoint_id?: string | null; provider: string; host_pattern: string; region?: string | null; models?: string[]; status: EndpointStatus }, by: string): LlmEndpointRow {
    if (!r.host_pattern.trim() || r.host_pattern.length > 253) throw new Error('host_pattern must be 1 to 253 characters');
    const id = r.endpoint_id ?? randomUUID(), now = Date.now();
    this.store.db.prepare(`INSERT INTO llm_endpoints (endpoint_id,provider,host_pattern,region,models,status,updated_at,updated_by) VALUES (?,?,?,?,?,?,?,?)
      ON CONFLICT(endpoint_id) DO UPDATE SET provider=excluded.provider, host_pattern=excluded.host_pattern, region=excluded.region, models=excluded.models, status=excluded.status, updated_at=excluded.updated_at, updated_by=excluded.updated_by`)
      .run(id, r.provider, r.host_pattern.toLowerCase().trim(), r.region ?? null, JSON.stringify(r.models ?? []), r.status, now, by);
    return this.rows().find((x) => x.endpoint_id === id)!;
  }
  remove(id: string) { this.store.db.prepare('DELETE FROM llm_endpoints WHERE endpoint_id = ?').run(id); }

  /** The catalogue entry for a host (`host` may include a port). Admin rows can add hosts to a provider. */
  provider(host: string): { entry: CatalogueEntry | null; row: LlmEndpointRow | null } {
    const h = host.toLowerCase();
    const row = this.rows().find((r) => globMatch(hostOnly(h), r.host_pattern) || globMatch(h, r.host_pattern)) ?? null;
    const entry = (row ? LLM_CATALOGUE.find((c) => c.provider === row.provider) : null) ?? LLM_CATALOGUE.find((c) => c.hosts.some((p) => globMatch(h, p) || globMatch(hostOnly(h), p)))
      ?? (row ? { provider: row.provider, name: row.provider, hosts: [row.host_pattern], api: 'openai', residency: 'set by an admin' } : null);
    return { entry, row };
  }

  /** Provider list for the AI providers screen: catalogue plus admin rows with their effective status. */
  providers() {
    const cfg = this.cfg();
    const rows = this.rows();
    return LLM_CATALOGUE.map((c) => {
      const mine = rows.filter((r) => r.provider === c.provider);
      const blocked = mine.some((r) => r.status === 'blocked');
      const allowedByCfg = !cfg.allowed.length || cfg.allowed.some((a) => a.provider === c.provider);
      const status: EndpointStatus = blocked ? 'blocked' : !allowedByCfg ? 'blocked' : mine.some((r) => r.status === 'under_review') ? 'under_review' : 'approved';
      return { provider: c.provider, name: c.name, hosts: c.hosts, residency: c.residency, local: !!c.local, status, endpoints: mine, traffic: this.traffic(c.provider) };
    });
  }

  private traffic(provider: string) {
    const row = this.store.db.prepare('SELECT value FROM kv WHERE key = ?').get(`llm.traffic.${provider}`) as { value: string } | undefined;
    return row ? JSON.parse(row.value) as { count: number; agents: string[]; last_seen: number } : { count: 0, agents: [], last_seen: 0 };
  }
  noteTraffic(provider: string, agent: string, now = Date.now()) {
    const t = this.traffic(provider);
    const agents = t.agents.includes(agent) ? t.agents : [...t.agents, agent].slice(0, 50);
    this.store.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(`llm.traffic.${provider}`, JSON.stringify({ count: t.count + 1, agents, last_seen: now }));
  }

  /**
   * Decides one destination. `classification` is the highest label seen in the session; with
   * llm.restricted_data_local_only a restricted session may only talk to local endpoints.
   */
  decide(host: string, o: { classification?: DataClass | null; model?: string | null; agent?: string }): LlmDecision {
    const cfg = this.cfg();
    const { entry, row } = this.provider(host);
    if (!entry) return { allowed: true, reason: 'not an LLM endpoint', provider: null, shadow: false, local: false };
    const local = !!entry.local;
    const base = { provider: entry.provider, shadow: false, local };
    if (row?.status === 'blocked') return { ...base, allowed: false, reason: `${entry.name} is blocked on the AI providers list` };
    if (cfg.allowed.length) {
      const a = cfg.allowed.find((x) => x.provider === entry.provider);
      if (!a) return { ...base, allowed: false, reason: `${entry.name} is not on llm.allowed` };
      if (a.regions.length) {
        const region = row?.region ?? null;
        if (!region) return { ...base, allowed: false, reason: `${entry.name} requires one of the regions ${a.regions.join(', ')} but this endpoint has no region on record (add it on the AI providers screen)` };
        if (!a.regions.includes(region)) return { ...base, allowed: false, reason: `${entry.name} endpoint is in ${region}, allowed regions: ${a.regions.join(', ')}` };
      }
      if (a.models.length && o.model && !a.models.some((g) => globMatch(o.model!, g))) return { ...base, allowed: false, reason: `model ${o.model} is not allowed for ${entry.name} (allowed: ${a.models.join(', ')})` };
    }
    if (row?.models.length && o.model && !row.models.some((g) => globMatch(o.model!, g))) return { ...base, allowed: false, reason: `model ${o.model} is not approved for this endpoint` };
    if (cfg.restricted_data_local_only && !local && o.classification && labelRank(o.classification) >= labelRank('restricted')) {
      return { ...base, allowed: false, reason: 'this session handled Restricted data and llm.restricted_data_local_only is on: only local models are allowed' };
    }
    if (row?.status === 'under_review') return { ...base, allowed: true, reason: `${entry.name} is under review` };
    return { ...base, allowed: true, reason: 'approved' };
  }

  // ---------- shadow AI ----------
  /** An LLM-shaped request to a host that is not in the catalogue or on an admin row. */
  noteShadow(host: string, agent: string, shape: string, now = Date.now()) {
    const h = hostOnly(host);
    if (this.provider(host).entry) return false;
    const r = this.store.db.prepare('SELECT * FROM wsb_shadow_ai WHERE host = ?').get(h) as { agents: string; count: number } | undefined;
    const agents = r ? JSON.parse(r.agents) as string[] : [];
    if (!agents.includes(agent)) agents.push(agent);
    this.store.db.prepare(`INSERT INTO wsb_shadow_ai (host,first_seen,last_seen,count,agents,shape) VALUES (?,?,?,?,?,?) ON CONFLICT(host) DO UPDATE SET last_seen=excluded.last_seen, count=count+1, agents=excluded.agents, shape=excluded.shape`)
      .run(h, now, now, 1, JSON.stringify(agents.slice(0, 50)), shape);
    return !r;
  }
  shadow() { return (this.store.db.prepare('SELECT * FROM wsb_shadow_ai ORDER BY last_seen DESC LIMIT 500').all() as any[]).map((r) => ({ ...r, agents: JSON.parse(r.agents) })); }
  dismissShadow(host: string) { this.store.db.prepare('DELETE FROM wsb_shadow_ai WHERE host = ?').run(hostOnly(host)); }
}

/** Does a request look like an LLM API call? Works on a URL path and, when visible, a JSON body. */
export function llmShape(path: string, body?: unknown): string | null {
  if (LLM_PATH.test(path)) return 'path';
  if (body && typeof body === 'object') {
    const b = body as Record<string, unknown>;
    if (typeof b.model === 'string' && (Array.isArray(b.messages) || typeof b.prompt === 'string' || typeof b.input === 'string' || Array.isArray(b.input))) return 'body';
  }
  return null;
}
