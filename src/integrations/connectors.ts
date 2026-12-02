// Shared store for connector configuration (identity providers, MDM, mail, notification channels) in wse_connectors.
// Config holds only `credential_ref`s (never values). Every change is audited; raising a connector's privileges
// (write scopes, remediation beyond tagging) and removing an alerting channel are weakening changes: admin plus a reason.
import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { z } from 'zod';
import { channelConfigSchema, idpConfigSchema, mailConfigSchema, mdmConfigSchema } from '../contracts/connectors.ts';
import { checkChange, type ChangeContext } from '../core/config.ts';
import type { AuditInput } from '../core/schema/audit.ts';

export const CONNECTOR_KINDS = ['idp', 'mdm', 'mail', 'channel'] as const;
export type ConnectorKind = (typeof CONNECTOR_KINDS)[number];
const SCHEMAS: Record<ConnectorKind, z.ZodType<any>> = { idp: idpConfigSchema, mdm: mdmConfigSchema, mail: mailConfigSchema, channel: channelConfigSchema };

export interface ConnectorRow<C = any> {
  id: string; kind: ConnectorKind; type: string; name: string; config: C; enabled: boolean; status: string; last_error: string | null;
  last_sync: number | null; cursor: string | null; created_at: number; updated_at: number; created_by: string;
}

export interface ConnectorHost { db: () => DatabaseSync; audit: (a: AuditInput) => unknown; now: () => number }

/** Privilege raises in a connector config: these need admin and a reason (weakening rules, brief). */
export function connectorWeakenings(kind: ConnectorKind, before: any | null, after: any, name: string): string[] {
  const w: string[] = [];
  if (after.write_scopes && !before?.write_scopes) w.push(`enable write scopes on ${kind} connector ${name}`);
  if (after.remediation && after.remediation !== 'tag_only' && before?.remediation !== after.remediation) w.push(`let mail connector ${name} ${after.remediation} messages`);
  return w;
}

export class ConnectorStore {
  private h: ConnectorHost;
  constructor(h: ConnectorHost) { this.h = h; }

  private row(r: any): ConnectorRow { return { ...r, config: JSON.parse(r.config), enabled: !!r.enabled } as ConnectorRow; }
  list(kind: ConnectorKind): ConnectorRow[] { return (this.h.db().prepare('SELECT * FROM wse_connectors WHERE kind = ? ORDER BY created_at').all(kind) as any[]).map((r) => this.row(r)); }
  get(id: string): ConnectorRow | null { const r = this.h.db().prepare('SELECT * FROM wse_connectors WHERE id = ?').get(id); return r ? this.row(r) : null; }

  save(kind: ConnectorKind, input: { id?: string; name: string; config: unknown; enabled?: boolean }, ctx: ChangeContext): ConnectorRow {
    const config = SCHEMAS[kind].parse(input.config);
    const existing = input.id ? this.get(input.id) : null;
    if (input.id && !existing) throw new Error('connector not found');
    if (existing && existing.kind !== kind) throw new Error('connector not found');
    const name = input.name.trim().slice(0, 200);
    if (!name) throw new Error('a name is required');
    checkChange(ctx, connectorWeakenings(kind, existing?.config ?? null, config, name));
    const now = this.h.now();
    const id = existing?.id ?? randomUUID();
    this.h.audit({ actor: ctx.actor, action: `${kind}.${existing ? 'updated' : 'created'}`, category: kind === 'idp' ? 'identity' : 'system', target: `${config.type}:${name}`, subject: id, before: existing?.config, after: config, reason: ctx.reason ?? null });
    this.h.db().prepare(`INSERT INTO wse_connectors (id,kind,type,name,config,enabled,status,last_error,last_sync,cursor,created_at,updated_at,created_by)
      VALUES (?,?,?,?,?,?,'new',NULL,NULL,NULL,?,?,?) ON CONFLICT(id) DO UPDATE SET type=excluded.type, name=excluded.name, config=excluded.config, enabled=excluded.enabled, updated_at=excluded.updated_at`)
      .run(id, kind, config.type, name, JSON.stringify(config), input.enabled === false ? 0 : 1, now, now, existing?.created_by ?? ctx.actor.id);
    return this.get(id)!;
  }

  remove(kind: ConnectorKind, id: string, ctx: ChangeContext) {
    const c = this.get(id);
    if (!c || c.kind !== kind) throw new Error('connector not found');
    checkChange(ctx, kind === 'channel' ? [`remove notification channel ${c.name}`] : []);
    this.h.audit({ actor: ctx.actor, action: `${kind}.removed`, category: kind === 'idp' ? 'identity' : 'system', target: `${c.type}:${c.name}`, subject: id, before: c.config, reason: ctx.reason ?? null });
    this.h.db().prepare('DELETE FROM wse_connectors WHERE id = ?').run(id);
  }

  setStatus(id: string, status: 'ok' | 'failing' | 'broken' | 'new', error: string | null, sync?: { at: number; cursor?: string | null }) {
    this.h.db().prepare('UPDATE wse_connectors SET status = ?, last_error = ?, last_sync = COALESCE(?, last_sync), cursor = CASE WHEN ? THEN ? ELSE cursor END WHERE id = ?')
      .run(status, error?.slice(0, 500) ?? null, sync?.at ?? null, sync && 'cursor' in sync ? 1 : 0, sync?.cursor ?? null, id);
  }
}
