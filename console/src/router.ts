// A small history-API router. The server answers every path under /console/ with index.html, so paths are real URLs
// (shareable, bookmarkable); filters live in the query string. App paths omit the /console prefix.
import { useEffect, useState } from 'react';
import { mergeParams, readParam, type ParamUpdates } from '../../src/renderer/ui/filter-url.ts';

export const BASE = '/console';
const read = () => ({ path: location.pathname.startsWith(BASE) ? location.pathname.slice(BASE.length) || '/' : '/', search: location.search });
export interface Loc { path: string; search: string }

export function navigate(to: string, replace = false) {
  const url = `${BASE}${to === '/' ? '/' : to}`;
  if (url === location.pathname + location.search) return;
  if (replace) history.replaceState(null, '', url); else history.pushState(null, '', url);
  window.dispatchEvent(new Event('ct-nav'));
}
export function useLocation(): Loc {
  const [loc, setLoc] = useState<Loc>(read);
  useEffect(() => {
    const f = () => setLoc(read());
    window.addEventListener('popstate', f);
    window.addEventListener('ct-nav', f);
    return () => { window.removeEventListener('popstate', f); window.removeEventListener('ct-nav', f); };
  }, []);
  return loc;
}
export const params = (search: string) => new URLSearchParams(search);
/** Match `/devices/:id` style patterns. */
export function match(pattern: string, path: string): Record<string, string> | null {
  const a = pattern.split('/'), b = path.split('/');
  if (a.length !== b.length) return null;
  const out: Record<string, string> = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i]!.startsWith(':')) { try { out[a[i]!.slice(1)] = decodeURIComponent(b[i]!); } catch { return null; } } else if (a[i] !== b[i]) return null;
  }
  return out;
}

/** One filter kept in the URL query (item 53): the URL is the state, so deep links and back/forward restore it. */
export function useParam(key: string, def = ''): [string, (v: string) => void] {
  const loc = useLocation();
  return [readParam(loc.search, key, def), (v) => setParams({ [key]: v === def ? null : v })];
}
/** Rewrites the query of the current page (replaceState: no history entry per keystroke). */
export function setParams(updates: ParamUpdates) {
  const q = mergeParams(location.search, updates);
  const path = location.pathname.startsWith(BASE) ? location.pathname.slice(BASE.length) || '/' : '/';
  navigate(`${path}${q ? `?${q}` : ''}`, true);
}
