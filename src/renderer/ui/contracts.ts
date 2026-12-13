// Component contracts (props) for the global UI rules of docs/V2_SPEC.md, implemented by WS-F in src/renderer/ui/ and
// used by every desktop and console screen. Types only. Strings come from ./strings.ts (StringKey), never literals.
import type { ReactNode } from 'react';
import type { Severity } from '../../core/schema.ts';
import type { Role } from '../../contracts/fleet.ts';

// ---------- screen states (loading, empty, error, offline, permission denied) ----------
export type ScreenState =
  | { kind: 'loading' }
  | { kind: 'ready' }
  /** empty state always offers the setup call to action */
  | { kind: 'empty'; title: string; body?: string; cta: { label: string; onClick: () => void } }
  /** support_id is the request id / diagnostic log id shown to the user for support */
  | { kind: 'error'; message: string; support_id: string; onRetry: () => void }
  | { kind: 'offline'; last_sync_at: number | null }
  | { kind: 'permission_denied'; required_role: Role };
export interface StateViewProps { state: ScreenState; children: ReactNode }

// ---------- list screens ----------
export interface ListColumn<T> {
  id: string;
  header: string;
  cell: (row: T) => ReactNode;
  /** sortable columns sort server-side for fleet lists */
  sortable?: boolean;
  width?: string;
}
export interface ListFilters {
  agent?: string[];
  user?: string[];
  device?: string[];
  severity?: Severity[];
  /** epoch ms; shown in the user's time zone with UTC on hover */
  from?: number;
  to?: number;
}
export interface SavedView { id: string; name: string; query: string; filters: ListFilters; sort: { column: string; dir: 'asc' | 'desc' } | null }
export interface BulkAction<T> {
  id: string;
  label: string;
  /** destructive or weakening bulk actions open a ConfirmDialog first */
  confirm?: Omit<ConfirmDialogProps, 'open' | 'onConfirm' | 'onCancel'>;
  run: (rows: T[], reason: string | null) => Promise<void>;
  /** e.g. block when a high-risk row is selected (item 3 bulk approvals) */
  disabledFor?: (rows: T[]) => string | null;
}
export interface ListScreenProps<T> {
  title: string;
  columns: ListColumn<T>[];
  /** cursor-paged loader (fleet API ?cursor=&limit=, max 500); the list virtualises rows for 100k+ items */
  load: (q: { search: string; filters: ListFilters; sort: SavedView['sort']; cursor: string | null; limit: number }) => Promise<{ items: T[]; next_cursor: string | null }>;
  getKey: (row: T) => string;
  filters: (keyof ListFilters)[];
  savedViews?: { list: SavedView[]; save: (v: Omit<SavedView, 'id'>) => Promise<void>; remove: (id: string) => Promise<void> };
  /** CSV and JSON export of the current query, including rows not yet loaded */
  exportRows: (format: 'csv' | 'json') => Promise<void>;
  bulkActions?: BulkAction<T>[];
  onOpen?: (row: T) => void;
  /** real-time updates with a visible live indicator and a pause toggle */
  live?: { connected: boolean; paused: boolean; onTogglePause: () => void };
  state?: ScreenState;
}

// ---------- entity detail pages ----------
export const ENTITY_TABS = ['overview', 'activity', 'risk', 'policies', 'history', 'audit'] as const;
export type EntityTab = (typeof ENTITY_TABS)[number];
export type EntityKind = 'agent' | 'device' | 'user' | 'session' | 'policy' | 'alert';
export interface EntityDetailProps {
  kind: EntityKind;
  id: string;
  title: ReactNode;
  severity?: Severity;
  /** every entity has all six tabs; a tab may render a StateView (empty, denied) but is never hidden */
  tabs: Record<EntityTab, () => ReactNode>;
  activeTab: EntityTab;
  onTab: (t: EntityTab) => void;
  actions?: ReactNode;
}

// ---------- three-line alert / decision pattern ----------
export interface AlertAction { id: string; label: string; kind?: 'primary' | 'danger' | 'default'; onClick: () => void }
export interface AlertLinesProps {
  severity: Severity;
  /** line 1 */
  what: ReactNode;
  /** line 2, with links to the evidence (event ids, rule, matched policy) */
  why: ReactNode;
  evidence?: { label: string; href: string }[];
  /** line 3: the next steps as action buttons */
  next: AlertAction[];
  at: number;
}

// ---------- confirmation for destructive or weakening actions ----------
export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  /** what will happen, in plain words (affected sessions, devices, people) */
  impact: string[];
  /** CRITICAL actions: the user types this phrase (device name, count of targets) to enable Confirm */
  typedConfirmation?: string;
  /** a reason is mandatory; it goes into the audit entry */
  reasonRequired: true;
  confirmLabel: string;
  destructive: boolean;
  onConfirm: (reason: string) => void | Promise<void>;
  onCancel: () => void;
}

// ---------- the components the shared library exports today (extracted from src/renderer/ui.tsx) ----------
export interface SeverityLabelProps { s: Severity; compact?: boolean }
