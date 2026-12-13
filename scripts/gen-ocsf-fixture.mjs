// Compiles the parts of the official OCSF schema that src/integrations/ocsf.ts uses into tests/fixtures/ocsf-1.3.0.json, so the
// mapper is checked against the published schema and not only against our own tables.
// Usage: download https://github.com/ocsf/ocsf-schema at tag 1.3.0, then: node scripts/gen-ocsf-fixture.mjs <folder>
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { OCSF_CLASS_DEFS, OCSF_OBJECTS } from '../src/integrations/ocsf.ts';

const dir = process.argv[2];
if (!dir) throw new Error('usage: node scripts/gen-ocsf-fixture.mjs <ocsf-schema folder>');
const read = (p) => JSON.parse(readFileSync(join(dir, p), 'utf8'));
const load = (folder) => new Map(readdirSync(join(dir, folder), { recursive: true }).filter((f) => String(f).endsWith('.json')).map((f) => { const j = read(join(folder, String(f))); return [j.name, j]; }));
const { version } = read('version.json');
const dict = read('dictionary.json').attributes, types = read('dictionary.json').types.attributes;
const objects = load('objects'), events = load('events'), categories = read('categories.json').attributes;

/** Own attributes plus $include files. Attributes that only a profile brings in are optional here and marked with the profile name. */
function own(node, profile) {
  const { $include = [], ...attrs } = node.attributes ?? {};
  const out = {};
  for (const f of [$include].flat()) {
    const inc = read(f);
    for (const [k, v] of Object.entries(own(inc, inc.meta === 'profile' ? inc.name : profile))) out[k] = { ...out[k], ...v };
  }
  for (const [k, v] of Object.entries(attrs)) {
    const { profile: _, ...prev } = out[k] ?? {};
    out[k] = { ...prev, ...v, enum: prev.enum || v.enum ? { ...prev.enum, ...v.enum } : undefined, ...(profile ? { profile } : {}) };
  }
  return out;
}
function resolve(map, node) {
  const parent = node.extends ? resolve(map, map.get(node.extends) ?? (() => { throw new Error(`no ${node.extends}`); })()) : { attrs: {}, constraints: {}, node: {} };
  const attrs = { ...parent.attrs };
  // a class that declares the attribute itself no longer depends on the profile its parent got it from
  for (const [k, v] of Object.entries(own(node))) attrs[k] = { ...attrs[k], profile: undefined, ...v, enum: attrs[k]?.enum || v.enum ? { ...attrs[k]?.enum, ...v.enum } : undefined };
  return { attrs, constraints: node.constraints ?? parent.constraints, node: { ...parent.node, ...node } };
}
function compile(attrs) {
  const out = {};
  for (const [k, v] of Object.entries(attrs).sort(([a], [b]) => (a < b ? -1 : 1))) {
    const d = dict[k];
    if (!d) throw new Error(`${k} is not in the dictionary`);
    const t = v.type ?? d.type;
    const isObject = !(t in types);
    // the schema server fills these three in per class; the source only has the base event's placeholder values
    const e = ['class_uid', 'category_uid', 'type_uid'].includes(k) ? {} : { ...d.enum, ...v.enum };
    out[k] = {
      type: isObject ? 'object' : (types[t].type ?? t),
      ...(isObject ? { object: t === 'object' || t === 'object_t' ? (v.object_type ?? d.object_type ?? 'object') : t } : {}),
      ...((v.is_array ?? d.is_array) ? { array: true } : {}),
      ...(v.profile ? { profile: v.profile } : v.requirement === 'required' ? { required: true } : {}),
      ...(Object.keys(e).length ? { enum: Object.fromEntries(Object.entries(e).map(([id, x]) => [id, x.caption])) } : {}),
    };
  }
  return out;
}

const fixture = { source: `https://github.com/ocsf/ocsf-schema tag ${version} (Apache-2.0)`, version, classes: {}, objects: {} };
for (const uid of Object.keys(OCSF_CLASS_DEFS)) {
  const hit = [...events.values()].find((e) => { const c = resolve(events, e).node; return e.uid != null && categories[c.category] && categories[c.category].uid * 1000 + e.uid === Number(uid); });
  if (!hit) { fixture.classes[uid] = null; continue; }
  const r = resolve(events, hit);
  fixture.classes[uid] = { name: hit.name, caption: hit.caption, category_uid: categories[r.node.category].uid, category_name: categories[r.node.category].caption, constraints: r.constraints, attributes: compile(r.attrs) };
}
for (const name of Object.keys(OCSF_OBJECTS)) {
  const o = objects.get(name);
  if (!o) { fixture.objects[name] = null; continue; }
  const r = resolve(objects, o);
  fixture.objects[name] = { constraints: r.constraints, attributes: compile(r.attrs) };
}
writeFileSync(new URL('../tests/fixtures/ocsf-1.3.0.json', import.meta.url), `${JSON.stringify(fixture, null, 1)}\n`);
console.log(`OCSF ${version}: ${Object.keys(fixture.classes).length} classes, ${Object.keys(fixture.objects).length} objects`);
