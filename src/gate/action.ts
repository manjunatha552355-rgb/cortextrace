import { createHash } from 'node:crypto';
import { z } from 'zod';
import { canonical } from '../storage/audit.ts';
import { DATA_CLASSES, makeEvent, type AgentEvent, type EventType } from '../core/schema.ts';

/** Everything the gate can decide on (item 1). */
export const ACTION_KINDS = [
  'command', 'file_write', 'file_read', 'file_delete', 'network', 'mcp_call', 'package_install', 'secret_request', 'git_push', 'browser_action',
] as const;
export type ActionKind = (typeof ACTION_KINDS)[number];

/** Read-only kinds fail open when the gate is unavailable; every other kind is risky and fails closed. */
export const READ_ONLY_KINDS: ReadonlySet<ActionKind> = new Set(['file_read']);
export const isRisky = (k: ActionKind) => !READ_ONLY_KINDS.has(k);

/** Longest action target the gate decides on; longer actions are denied, never cut down (red team). */
export const ACTION_TARGET_MAX = 4096;

export const actionRequestSchema = z.object({
  kind: z.enum(ACTION_KINDS),
  /** command line, file path, host:port, MCP server/tool, package name or secret ref */
  target: z.string().min(1).max(ACTION_TARGET_MAX),
  arguments: z.record(z.string(), z.unknown()).default({}),
  agent_type: z.string().min(1).max(64).regex(/^[a-zA-Z0-9._-]+$/),
  session_id: z.string().max(200).nullable().default(null),
  workspace: z.string().max(1024).nullable().default(null),
  tool_name: z.string().max(200).nullable().default(null),
  classification: z.enum(DATA_CLASSES).nullable().default(null),
  /** engine-assigned for hook and proxy traffic; ignored when an API client sends it */
  user_id: z.string().max(200).nullable().default(null),
  device_id: z.string().max(128).nullable().default(null),
});
export type ActionRequest = z.infer<typeof actionRequestSchema>;
export type ActionInput = z.input<typeof actionRequestSchema>;

/** SHA-256 over normalised kind, target and arguments: the "same action" identity for caching and fatigue detection. */
export function actionHash(r: Pick<ActionRequest, 'kind' | 'target' | 'arguments'>): string {
  return createHash('sha256').update(canonical({ kind: r.kind, target: r.target.trim().replace(/\s+/g, ' '), arguments: r.arguments })).digest('hex');
}

const PKG_INSTALL = /\b(?:(?:npm|pnpm|yarn|bun)\s+(?:add|install|i)\s+[@\w]|pip3?\s+install\s+[\w-]|uv\s+(?:add|pip\s+install)\s|cargo\s+(?:add|install)\s|go\s+(?:get|install)\s|gem\s+install\s|brew\s+install\s)/;
const GIT_PUSH = /\bgit\s+push\b/;
const BROWSER_TOOL = /^(?:browser|playwright|puppeteer|computer)[_.-]|mcp__(?:playwright|puppeteer|browser)/i;

/** Maps a normalised event to the action it represents, or null when the event is not something the gate decides. */
export function actionFromEvent(e: AgentEvent): ActionRequest | null {
  const r = actionOf(e);
  // Payload strings are capped at 4096 plus a truncation marker; the gate target limit is 4096. A padded command must
  // still be decided (and recorded), never rejected by validation (red-team RT-GATE-04).
  return r && r.target.length > 4096 ? { ...r, target: r.target.slice(0, 4096) } : r;
}

function actionOf(e: AgentEvent): ActionRequest | null {
  const p = e.payload as Record<string, any>;
  const base = {
    agent_type: e.agent_type, session_id: e.session_id, workspace: e.workspace, tool_name: typeof p.tool_name === 'string' ? p.tool_name : null,
    classification: e.classification, user_id: e.user_id, device_id: e.device_id,
  };
  const str = (v: unknown) => (typeof v === 'string' && v ? v : null);
  switch (e.event_type) {
    case 'command_execution': {
      const cmd = str(p.command);
      if (!cmd) return null;
      const kind: ActionKind = GIT_PUSH.test(cmd) ? 'git_push' : PKG_INSTALL.test(cmd) ? 'package_install' : 'command';
      return { ...base, kind, target: cmd, arguments: p.cwd ? { cwd: p.cwd } : {} };
    }
    case 'file_modified': case 'file_created': {
      const path = str(p.path);
      return path ? { ...base, kind: 'file_write', target: path, arguments: {} } : null;
    }
    case 'file_deleted': {
      const path = str(p.path);
      return path ? { ...base, kind: 'file_delete', target: path, arguments: {} } : null;
    }
    case 'file_read': case 'directory_access': {
      const path = str(p.path) ?? str(p.pattern);
      return path ? { ...base, kind: 'file_read', target: path, arguments: {} } : null;
    }
    case 'mcp_call': {
      const target = `${p.mcp_server ?? '?'}/${p.mcp_tool ?? p.tool_name ?? '?'}`;
      const kind: ActionKind = BROWSER_TOOL.test(String(p.tool_name ?? '')) ? 'browser_action' : 'mcp_call';
      return { ...base, kind, target, arguments: typeof p.arguments === 'object' && p.arguments ? p.arguments : {} };
    }
    case 'network_connection_metadata': {
      const host = str(p.host) ?? str(p.remote_ip) ?? (str(p.url) ? (() => { try { return new URL(p.url).hostname; } catch { return null; } })() : null);
      return host ? { ...base, kind: 'network', target: p.remote_port ? `${host}:${p.remote_port}` : host, arguments: p.url ? { url: p.url } : {} } : null;
    }
    case 'tool_call': {
      if (BROWSER_TOOL.test(String(p.tool_name ?? ''))) return { ...base, kind: 'browser_action', target: String(p.tool_name), arguments: typeof p.arguments === 'object' && p.arguments ? p.arguments : {} };
      return null;
    }
    default:
      return null;
  }
}

const KIND_EVENT: Record<ActionKind, EventType> = {
  command: 'command_execution', package_install: 'command_execution', git_push: 'command_execution',
  file_write: 'file_modified', file_delete: 'file_deleted', file_read: 'file_read', network: 'network_connection_metadata',
  mcp_call: 'mcp_call', browser_action: 'tool_call', secret_request: 'tool_call',
};

/** The reverse: an ActionRequest submitted directly (API, SDK, proxy) as an event, so the existing rules can run on it. */
export function eventFromAction(r: ActionRequest): AgentEvent {
  const payload: Record<string, unknown> = { tool_name: r.tool_name ?? undefined, gate_action: r.kind };
  switch (r.kind) {
    case 'command': case 'package_install': case 'git_push': payload.command = r.target; break;
    case 'file_write': case 'file_delete': case 'file_read': payload.path = r.target; break;
    case 'network': {
      const [host, port] = r.target.split(/:(?=\d+$)/);
      payload.host = host; if (port) payload.remote_port = Number(port);
      if (typeof r.arguments.url === 'string') payload.url = r.arguments.url;
      break;
    }
    case 'mcp_call': {
      const [server, tool] = r.target.split('/');
      Object.assign(payload, { mcp_server: server, mcp_tool: tool, arguments: r.arguments });
      break;
    }
    default: payload.arguments = { target: r.target, ...r.arguments };
  }
  return makeEvent({
    event_type: KIND_EVENT[r.kind], source: 'api', agent_type: r.agent_type, agent_id: `${r.agent_type}@local`, session_id: r.session_id,
    workspace: r.workspace, payload, classification: r.classification, user_id: r.user_id, device_id: r.device_id,
  });
}
