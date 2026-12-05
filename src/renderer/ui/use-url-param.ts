// One filter kept in the desktop page URL (`#/live?agent=x`), read once at mount and written with replaceState (no
// history entry per keystroke, no route change). A value equal to its default is left out. Item 53.
import { useCallback, useState } from 'react';
import { hashQuery, hashWith, readParam } from './filter-url.ts';

export function useUrlParam(key: string, def = ''): [string, (v: string) => void] {
  const [value, setValue] = useState(() => readParam(hashQuery(location.hash), key, def));
  const set = useCallback((v: string) => { setValue(v); history.replaceState(null, '', hashWith(location.hash, { [key]: v === def ? null : v })); }, [key, def]);
  return [value, set];
}
/** A filter limited to known values; anything else in a hand-edited URL falls back to the default. */
export function useUrlChoice<T extends string>(key: string, allowed: readonly T[], def: T): [T, (v: T) => void] {
  const [v, set] = useUrlParam(key, def);
  return [(allowed as readonly string[]).includes(v) ? (v as T) : def, set as (v: T) => void];
}
