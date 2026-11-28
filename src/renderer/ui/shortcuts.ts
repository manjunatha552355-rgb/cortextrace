// Keyboard shortcuts (item 59): global command palette (Ctrl or Cmd + K), `?` shortcut sheet, two-key "g" sequences.
// Pure TypeScript key-sequence matcher; the React hook lives in screens.tsx.

export interface Shortcut { keys: string; label: string; /** page id for g-sequences, or an action id */ to: string }

export const GLOBAL_SHORTCUTS: Shortcut[] = [
  { keys: 'mod+k', label: 'Command palette', to: 'palette' },
  { keys: '?', label: 'Keyboard shortcuts', to: 'help' },
  { keys: 'g h', label: 'Go to Home', to: 'home' },
  { keys: 'g f', label: 'Go to the live feed', to: 'feed' },
  { keys: 'g a', label: 'Go to Approvals', to: 'approvals' },
  { keys: 'g i', label: 'Go to Incidents', to: 'incidents' },
  { keys: 'g s', label: 'Go to Settings', to: 'settings' },
];
export const INBOX_SHORTCUTS: Shortcut[] = [
  { keys: 'j', label: 'Next approval', to: 'next' }, { keys: 'k', label: 'Previous approval', to: 'prev' },
  { keys: 'a', label: 'Approve', to: 'approve' }, { keys: 'd', label: 'Deny', to: 'deny' }, { keys: 'i', label: 'Ask for info', to: 'ask' }, { keys: 'Enter', label: 'Open details', to: 'open' },
  { keys: 'x', label: 'Select for bulk decision (identical low-risk only)', to: 'select' },
];

/** True when the key event comes from a place where typing must not trigger shortcuts. */
export const isTyping = (t: EventTarget | null) => {
  const el = t as { tagName?: string; isContentEditable?: boolean } | null;
  return !!el && (el.isContentEditable === true || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName ?? ''));
};

/**
 * Feeds keys one at a time; returns the matched shortcut target, or null. A "g" waits up to 1.5 s for its second key.
 * Modifier shortcuts are given as "mod+k" and match Ctrl or Cmd.
 */
export function createSequencer(shortcuts: Shortcut[], timeoutMs = 1500) {
  let pending: { key: string; at: number } | null = null;
  return (e: { key: string; ctrlKey?: boolean; metaKey?: boolean; altKey?: boolean }, now = Date.now()): string | null => {
    const key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
    if (e.ctrlKey || e.metaKey) {
      pending = null;
      return shortcuts.find((s) => s.keys === `mod+${key}`)?.to ?? null;
    }
    if (e.altKey) return null;
    if (pending && now - pending.at <= timeoutMs) {
      const seq = `${pending.key} ${key}`;
      pending = null;
      const hit = shortcuts.find((s) => s.keys === seq);
      if (hit) return hit.to;
    }
    pending = null;
    if (shortcuts.some((s) => s.keys.startsWith(`${key} `))) { pending = { key, at: now }; return null; }
    return shortcuts.find((s) => s.keys === e.key || s.keys === key)?.to ?? null;
  };
}
