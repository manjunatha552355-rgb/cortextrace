// Live feed client (WSC-28): GET /v2/stream as Server-Sent Events over fetch (EventSource cannot send the Bearer header).
// Each message only says "something changed": the screen re-reads its list route, so the list stays the source of truth
// and a missed message costs nothing. When the stream cannot be opened or drops, the screen polls every 15 seconds and
// the chip says so; the stream is retried every 30 seconds.
import { useEffect, useState } from 'react';
import { getToken } from './api.ts';

export type LiveState = 'connecting' | 'live' | 'polling';
export const POLL_MS = 15_000;
const RETRY_MS = 30_000;
const DEBOUNCE_MS = 1000;

/** `topics` e.g. 'events' or 'alerts'. Returns the connection state and a counter that changes when the screen should reload. */
export function useLive(topics: string): { state: LiveState; tick: number } {
  const [state, setState] = useState<LiveState>('connecting');
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const ac = new AbortController();
    let pending: ReturnType<typeof setTimeout> | null = null;
    const bump = () => { if (!pending) pending = setTimeout(() => { pending = null; setTick((n) => n + 1); }, DEBOUNCE_MS); };
    const sleep = (ms: number) => new Promise<void>((r) => { const t = setTimeout(r, ms); ac.signal.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true }); });
    const poll = setInterval(() => { if (!document.hidden) setState((s) => { if (s !== 'live') bump(); return s; }); }, POLL_MS);
    (async () => {
      while (!ac.signal.aborted) {
        try {
          const res = await fetch(`/v2/stream?topics=${encodeURIComponent(topics)}`, { headers: { accept: 'text/event-stream', ...(getToken() ? { authorization: `Bearer ${getToken()}` } : {}) }, signal: ac.signal, credentials: 'omit', cache: 'no-store' });
          if (!res.ok || !res.body) throw new Error(String(res.status));
          setState('live');
          bump(); // anything missed while the stream was down
          const reader = res.body.getReader();
          const dec = new TextDecoder();
          let buf = '';
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            const frames = buf.split('\n\n');
            buf = frames.pop() ?? '';
            if (frames.some((f) => /^event: message$/m.test(f))) bump();
          }
        } catch { /* fall through to polling */ }
        if (ac.signal.aborted) return;
        setState('polling');
        await sleep(RETRY_MS);
      }
    })();
    return () => { ac.abort(); clearInterval(poll); if (pending) clearTimeout(pending); };
  }, [topics]);
  return { state, tick };
}
