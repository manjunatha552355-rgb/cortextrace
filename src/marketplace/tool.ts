// Authoring and CI tool for community content (item 36). Used by maintainers and by the community-content CI:
//   node src/marketplace/tool.ts keygen <dir>                         new publisher key (private PEM stays with you)
//   node src/marketplace/tool.ts validate <pack.json>                 CI validation: schema, content, positive and negative examples
//   node src/marketplace/tool.ts sign <pack.json> <key.pem> <out>     validate, then sign into a pack file
//   node src/marketplace/tool.ts index <index.json> <key.pem> <out>   sign an index (packs[].sha256 are taken from signed pack files listed in it)
//   node src/marketplace/tool.ts verify <signed file> <public-key.json>
// Exit code 1 on any failure, so a malformed submission fails CI.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { generateSigningKey, loadPrivateKey, signDocument, publicRef, fingerprintOf, publicKeySchema } from '../core/signed-docs.ts';
import { packIndexSchema, parseSignedFile, signedFileSchema, validatePack, verifyIndexFile, verifyPackFile, type SignedFile } from './pack.ts';

export function signPackFile(packJson: unknown, privatePem: string): { file: SignedFile; errors: string[] } {
  const check = validatePack(packJson);
  if (!check.ok) return { file: null as never, errors: check.errors };
  const { envelope, publisher_key } = signDocument('rule_pack', packJson, loadPrivateKey(privatePem));
  return { file: signedFileSchema.parse({ format: 'cortextrace-rule-pack/1', publisher_key, envelope }), errors: [] };
}

export function signIndexFile(indexJson: unknown, privatePem: string): { file: SignedFile; errors: string[] } {
  const r = packIndexSchema.safeParse(indexJson);
  if (!r.success) return { file: null as never, errors: r.error.issues.slice(0, 10).map((i) => `${i.path.join('.')}: ${i.message}`) };
  const { envelope, publisher_key } = signDocument('rule_pack', r.data, loadPrivateKey(privatePem));
  return { file: signedFileSchema.parse({ format: 'cortextrace-rule-pack-index/1', publisher_key, envelope }), errors: [] };
}

function main(argv: string[]): number {
  const [cmd, a, b, c] = argv;
  const out = (s: string) => process.stdout.write(`${s}\n`);
  const fail = (errs: string[]) => { for (const e of errs) process.stderr.write(`error: ${e}\n`); return 1; };
  try {
    if (cmd === 'keygen' && a) {
      const k = generateSigningKey();
      mkdirSync(a, { recursive: true });
      writeFileSync(join(a, 'publisher.key.pem'), k.privatePem, { mode: 0o600 });
      writeFileSync(join(a, 'publisher.pub.json'), JSON.stringify(k.publicKey, null, 2));
      out(`key id ${k.publicKey.key_id}\nfingerprint ${fingerprintOf(k.publicKey.public_key)}\nKeep publisher.key.pem secret; give publisher.pub.json to people who should trust your packs.`);
      return 0;
    }
    if (cmd === 'validate' && a) {
      const v = validatePack(JSON.parse(readFileSync(a, 'utf8')));
      if (!v.ok) return fail(v.errors);
      out(`ok: ${v.pack!.pack_id} ${v.pack!.version}, ${v.items.length} item(s), all examples behave as declared`);
      return 0;
    }
    if (cmd === 'sign' && a && b && c) {
      const r = signPackFile(JSON.parse(readFileSync(a, 'utf8')), readFileSync(b, 'utf8'));
      if (r.errors.length) return fail(r.errors);
      writeFileSync(c, JSON.stringify(r.file, null, 2));
      out(`signed ${c} (sha256 ${r.file.envelope.sha256})`);
      return 0;
    }
    if (cmd === 'index' && a && b && c) {
      const r = signIndexFile(JSON.parse(readFileSync(a, 'utf8')), readFileSync(b, 'utf8'));
      if (r.errors.length) return fail(r.errors);
      writeFileSync(c, JSON.stringify(r.file, null, 2));
      out(`signed ${c}`);
      return 0;
    }
    if (cmd === 'verify' && a && b) {
      const f = parseSignedFile(readFileSync(a, 'utf8'));
      if (!f.ok) return fail([f.reason]);
      const key = publicKeySchema.parse(JSON.parse(readFileSync(b, 'utf8')));
      if (f.file.publisher_key.key_id !== key.key_id) return fail([`signed by ${f.file.publisher_key.key_id}, not ${key.key_id}`]);
      if (f.file.format === 'cortextrace-rule-pack-index/1') { const v = verifyIndexFile(f.file, key); return v.ok ? (out(`ok: index with ${v.index.packs.length} pack(s)`), 0) : fail([v.reason]); }
      const v = verifyPackFile(f.file, key);
      return v.ok ? (out(`ok: ${v.pack!.pack_id} ${v.pack!.version}`), 0) : fail(v.errors);
    }
    process.stderr.write('usage: tool.ts keygen <dir> | validate <pack.json> | sign <pack.json> <key.pem> <out> | index <index.json> <key.pem> <out> | verify <file> <pub.json>\n');
    return 2;
  } catch (e) {
    return fail([(e as Error).message]);
  }
}

if (process.argv[1] && import.meta.filename === process.argv[1]) process.exit(main(process.argv.slice(2)));
export { publicRef };
