// Who is signed in (GET /v2/me), which view they use, and theme handling.
import { createContext, useContext } from 'react';
import type { Me } from './types.ts';
import type { ViewId } from './vm/nav.ts';

export interface AppCtx { me: Me; view: ViewId; setView: (v: ViewId) => void; switchTenant: (id: string) => Promise<void>; refreshMe: () => void }
export const AppContext = createContext<AppCtx | null>(null);
export function useApp(): AppCtx {
  const c = useContext(AppContext);
  if (!c) throw new Error('useApp outside the signed-in shell');
  return c;
}

export const THEME_KEY = 'ct_console_theme';
export type ThemeChoice = 'system' | 'light' | 'dark' | 'high-contrast';
export function storedTheme(): ThemeChoice {
  try { const v = localStorage.getItem(THEME_KEY); return v === 'light' || v === 'dark' || v === 'high-contrast' ? v : 'system'; } catch { return 'system'; }
}
/** Light, dark and high contrast come from the shared tokens; "system" removes the attribute so the OS setting applies. */
export function applyTheme(t: ThemeChoice) {
  if (t === 'system') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', t);
  try { if (t === 'system') localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, t); } catch { /* not persisted */ }
}
