import { test } from 'node:test';
import assert from 'node:assert/strict';
import { placeLabels } from '../src/renderer/ui/labels.ts';

test('graph labels never overlap; agents win, hovered always shows, plain nodes only when zoomed', () => {
  const n = (id: string, kind: string, x: number, y: number, risk = 0) => ({ id, kind, x, y, risk });
  const nodes = [n('e1', 'security_event', 0, 0, 50), n('a1', 'agent', 5, 2), n('e2', 'security_event', 400, 0, 90), n('f1', 'file', 800, 0)];
  const text = () => 'a fairly long label text';
  const r = () => 8;
  const shown = placeLabels(nodes, 1, null, null, text, r);
  assert.deepEqual([...shown].sort(), ['a1', 'e2'], 'e1 overlaps the agent label and is left out; a plain file is not labelled at zoom 1');
  assert.ok(placeLabels(nodes, 1, 'e1', null, text, r).has('e1'), 'a hovered node always shows its label');
  assert.ok(placeLabels(nodes, 2, null, null, text, r).has('f1'), 'zoomed in, plain nodes get labels where there is room');
});
