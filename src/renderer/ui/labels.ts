// Graph label placement: which node labels to draw so none overlap (Relationships screen).
export interface LabelNode { id: string; kind: string; risk: number; x?: number; y?: number }

/** Ids of nodes whose label is drawn: greedy by priority, skipping any label box that overlaps one already placed (graph units). */
export function placeLabels<N extends LabelNode>(nodes: N[], k: number, hover: string | null, selected: string | null, text: (n: N) => string, radius: (n: N) => number): Set<string> {
  const prio = (n: N) => (n.id === hover || n.id === selected ? 0 : n.kind === 'agent' ? 1 : n.kind === 'mcp_server' ? 2 : n.kind === 'security_event' ? 3 - n.risk / 100 : k > 1.6 ? 4 : -1);
  const boxes: [number, number, number, number][] = [];
  const out = new Set<string>();
  for (const n of [...nodes].filter((x) => prio(x) >= 0).sort((a, b) => prio(a) - prio(b))) {
    const fs = 11 / k, w = text(n).length * fs * 0.58, h = fs * 1.3, x = (n.x ?? 0) - w / 2, y = (n.y ?? 0) + radius(n) + 12 / k - fs;
    const forced = n.id === hover || n.id === selected;
    if (!forced && boxes.some(([bx, by, bw, bh]) => x < bx + bw && bx < x + w && y < by + bh && by < y + h)) continue;
    boxes.push([x, y, w, h]); out.add(n.id);
  }
  return out;
}
