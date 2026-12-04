// A stand-in for an HSM wrapper script, run by tests as `node signer-command-stub.ts <seed-hex> [mode] <public-key|sign>`.
// It speaks the protocol of server/signer.ts (public-key / sign, message on stdin, base64 on stdout) with a software key.
import { createPrivateKey, createPublicKey, sign } from 'node:crypto';

const [seedHex, mode, verb] = process.argv.slice(2) as [string, string, string];
const keyFrom = (hex: string) => createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(hex, 'hex')]), format: 'der', type: 'pkcs8' });
const key = keyFrom(seedHex);
const raw = (k: ReturnType<typeof createPrivateKey>) => createPublicKey(k).export({ format: 'der', type: 'spki' }).subarray(12).toString('base64');

if (mode === 'leak-check' && process.env.CT_NOT_LISTED_SECRET) { process.stderr.write('secret leaked into the environment'); process.exit(9); }
if (mode === 'require-pin' && verb === 'sign' && process.env.CT_PIN !== '4711') { process.stderr.write('PIN missing'); process.exit(5); }
if (mode.startsWith('tenant:') && process.env.CT_TENANT_ID !== mode.slice(7)) { process.stderr.write('wrong tenant'); process.exit(6); }
if (mode === 'fail') { process.stderr.write('HSM is locked'); process.exit(3); }
// `hang` never answers, on either verb: the timeout must fire whatever the machine load (a 1 s budget cannot also cover a cold node start).
if (mode === 'hang') setInterval(() => {}, 1000);
else if (verb === 'public-key') process.stdout.write(`${raw(key)}\n`);
else if (verb === 'sign') {
  const chunks: Buffer[] = [];
  process.stdin.on('data', (c) => chunks.push(c));
  process.stdin.on('end', () => {
    const msg = Buffer.concat(chunks);
    if (mode === 'big') return void process.stdout.write('A'.repeat(10_000));
    if (mode === 'echo-env') return void process.stdout.write(`${Buffer.from(`${process.env.CT_TENANT_ID}|${process.env.CT_PIN ?? ''}`).toString('base64')}\n`);
    // `wrong-key` signs with a different key than the one it reports: the server must notice
    const signer = mode === 'wrong-key' ? keyFrom('11'.repeat(32)) : key;
    process.stdout.write(`${sign(null, msg, signer).toString('base64')}\n`);
  });
} else process.exit(2);
