// Minimal structural proto3 checker (no protoc dependency): syntax, package, imports, balanced blocks, unique field
// numbers and names per message (oneof members share the message's numbering), enum zero values, and type resolution.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

export interface ProtoField { name: string; number: number; type: string; repeated: boolean; oneof: string | null }
export interface ProtoMessage { name: string; fields: ProtoField[]; reserved: number[] }
export interface ProtoEnum { name: string; values: { name: string; number: number }[] }
export interface ProtoRpc { name: string; input: string; output: string; clientStream: boolean; serverStream: boolean }
export interface ProtoFile { path: string; package: string; imports: string[]; messages: ProtoMessage[]; enums: ProtoEnum[]; services: { name: string; rpcs: ProtoRpc[] }[] }

const SCALARS = new Set(['double', 'float', 'int32', 'int64', 'uint32', 'uint64', 'sint32', 'sint64', 'fixed32', 'fixed64', 'sfixed32', 'sfixed64', 'bool', 'string', 'bytes']);

function tokenize(src: string): string[] {
  const out: string[] = [];
  const re = /\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[A-Za-z_][\w.]*|\d+|[{}()<>;=,[\]]|(.)/g;
  for (const m of src.matchAll(re)) {
    if (m[1] !== undefined) throw new Error(`unexpected character ${JSON.stringify(m[1])}`);
    const t = m[0];
    if (/^\s/.test(t) || t.startsWith('//') || t.startsWith('/*')) continue;
    out.push(t);
  }
  return out;
}

export function parseProto(path: string, src: string): ProtoFile {
  const t = tokenize(src);
  let i = 0;
  const peek = () => t[i];
  const next = () => { if (i >= t.length) throw new Error('unexpected end of file'); return t[i++]!; };
  const expect = (v: string) => { const x = next(); if (x !== v) throw new Error(`expected "${v}" but found "${x}" (token ${i})`); };
  const file: ProtoFile = { path, package: '', imports: [], messages: [], enums: [], services: [] };

  expect('syntax'); expect('='); if (next() !== '"proto3"') throw new Error('syntax must be "proto3"'); expect(';');

  const skipOption = () => { while (next() !== ';'); };
  const fieldNumber = (s: string) => { const n = Number(s); if (!Number.isInteger(n)) throw new Error(`bad field number ${s}`); return n; };

  function parseEnum(prefix: string) {
    const e: ProtoEnum = { name: prefix + next(), values: [] };
    expect('{');
    while (peek() !== '}') {
      if (peek() === 'option') { skipOption(); continue; }
      if (peek() === 'reserved') { while (next() !== ';'); continue; }
      const name = next(); expect('=');
      const num = fieldNumber(next());
      if (peek() === '[') while (next() !== ']');
      expect(';');
      e.values.push({ name, number: num });
    }
    expect('}');
    if (e.values[0]?.number !== 0) throw new Error(`enum ${e.name}: the first value must be 0`);
    const names = e.values.map((v) => v.name);
    if (new Set(names).size !== names.length) throw new Error(`enum ${e.name}: duplicate value name`);
    const nums = e.values.map((v) => v.number);
    if (new Set(nums).size !== nums.length) throw new Error(`enum ${e.name}: duplicate value number`);
    file.enums.push(e);
  }

  function parseField(m: ProtoMessage, oneof: string | null) {
    let repeated = false;
    if (peek() === 'repeated' || peek() === 'optional') repeated = next() === 'repeated';
    let type = next();
    if (type === 'map') { expect('<'); const k = next(); expect(','); const v = next(); expect('>'); type = `map<${k},${v}>`; }
    const name = next(); expect('=');
    const number = fieldNumber(next());
    if (peek() === '[') while (next() !== ']');
    expect(';');
    m.fields.push({ name, number, type, repeated, oneof });
  }

  function parseMessage(prefix: string) {
    const m: ProtoMessage = { name: prefix + next(), fields: [], reserved: [] };
    expect('{');
    while (peek() !== '}') {
      const k = peek();
      if (k === 'message') { next(); parseMessage(`${m.name}.`); continue; }
      if (k === 'enum') { next(); parseEnum(`${m.name}.`); continue; }
      if (k === 'option') { skipOption(); continue; }
      if (k === 'reserved') { next(); while (peek() !== ';') { const x = next(); if (/^\d+$/.test(x)) m.reserved.push(Number(x)); } next(); continue; }
      if (k === 'oneof') {
        next(); const o = next(); expect('{');
        while (peek() !== '}') parseField(m, o);
        expect('}');
        continue;
      }
      parseField(m, null);
    }
    expect('}');
    const nums = m.fields.map((f) => f.number);
    const dupN = nums.find((n, j) => nums.indexOf(n) !== j);
    if (dupN !== undefined) throw new Error(`message ${m.name}: field number ${dupN} used twice`);
    const names = m.fields.map((f) => f.name);
    const dupName = names.find((n, j) => names.indexOf(n) !== j);
    if (dupName) throw new Error(`message ${m.name}: field name ${dupName} used twice`);
    for (const n of nums) {
      if (n < 1 || n > 536_870_911 || (n >= 19_000 && n <= 19_999)) throw new Error(`message ${m.name}: field number ${n} out of range`);
      if (m.reserved.includes(n)) throw new Error(`message ${m.name}: field number ${n} is reserved`);
    }
    for (const f of m.fields) if (!/^[a-z][a-z0-9_]*$/.test(f.name)) throw new Error(`message ${m.name}: field ${f.name} must be snake_case`);
    file.messages.push(m);
  }

  function parseService() {
    const s = { name: next(), rpcs: [] as ProtoRpc[] };
    expect('{');
    while (peek() !== '}') {
      if (peek() === 'option') { skipOption(); continue; }
      expect('rpc');
      const name = next(); expect('(');
      let clientStream = false; if (peek() === 'stream') { next(); clientStream = true; }
      const input = next(); expect(')'); expect('returns'); expect('(');
      let serverStream = false; if (peek() === 'stream') { next(); serverStream = true; }
      const output = next(); expect(')');
      if (peek() === '{') { next(); while (next() !== '}'); } else expect(';');
      s.rpcs.push({ name, input, output, clientStream, serverStream });
    }
    expect('}');
    file.services.push(s);
  }

  while (i < t.length) {
    const k = next();
    if (k === 'package') { if (file.package) throw new Error('more than one package'); file.package = next(); expect(';'); }
    else if (k === 'import') { if (peek() === 'public' || peek() === 'weak') next(); file.imports.push(next().slice(1, -1)); expect(';'); }
    else if (k === 'option') { while (next() !== ';'); }
    else if (k === 'message') parseMessage('');
    else if (k === 'enum') parseEnum('');
    else if (k === 'service') parseService();
    else throw new Error(`unexpected top-level token "${k}"`);
  }
  if (!file.package) throw new Error('missing package');
  return file;
}

/** Parses every .proto under `root` and checks cross-file rules: package matches the directory, imports exist, types resolve. */
export function checkProtoTree(root: string): ProtoFile[] {
  const paths: string[] = [];
  const walk = (d: string) => { for (const f of readdirSync(d)) { const p = join(d, f); if (statSync(p).isDirectory()) walk(p); else if (f.endsWith('.proto')) paths.push(p); } };
  walk(root);
  const files = paths.map((p) => {
    const rel = relative(root, p).split(sep).join('/');
    try { return parseProto(rel, readFileSync(p, 'utf8')); } catch (e) { throw new Error(`${rel}: ${(e as Error).message}`); }
  });
  const byPath = new Map(files.map((f) => [f.path, f]));
  for (const f of files) {
    const dir = f.path.split('/').slice(0, -1).join('.');
    if (f.package !== dir) throw new Error(`${f.path}: package ${f.package} does not match its directory (${dir})`);
    for (const imp of f.imports) if (!byPath.has(imp)) throw new Error(`${f.path}: import ${imp} not found`);
    const visible = [f, ...f.imports.map((p) => byPath.get(p)!)];
    const known = new Set<string>();
    for (const v of visible) for (const n of [...v.messages.map((m) => m.name), ...v.enums.map((e) => e.name)]) { known.add(n); known.add(`${v.package}.${n}`); }
    const resolves = (type: string, scope: string) => {
      if (SCALARS.has(type)) return true;
      const parts = scope.split('.');
      for (let k = parts.length; k >= 0; k--) if (known.has([...parts.slice(0, k), type].filter(Boolean).join('.'))) return true;
      return known.has(type);
    };
    for (const m of f.messages) for (const fl of m.fields) {
      const types = fl.type.startsWith('map<') ? fl.type.slice(4, -1).split(',') : [fl.type];
      for (const ty of types) if (!resolves(ty, m.name)) throw new Error(`${f.path}: ${m.name}.${fl.name} has unknown type ${ty}`);
    }
    for (const s of f.services) for (const r of s.rpcs) for (const ty of [r.input, r.output]) if (!resolves(ty, '')) throw new Error(`${f.path}: rpc ${s.name}.${r.name} has unknown type ${ty}`);
  }
  return files;
}
