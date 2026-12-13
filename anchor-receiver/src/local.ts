// Local HTTP server around the receiver core, for development and the LocalStack test.
//   node src/local.ts --memory           in-memory store + throwaway key (prints a device token)
//   node src/local.ts                    AWS deps from env (ANCHOR_BUCKET, KMS_KEY_ID, AWS_ENDPOINT_URL for LocalStack)
import { createServer, type Server } from 'node:http';
import { randomBytes } from 'node:crypto';
import { parseArgs } from 'node:util';
import { handle, sha256, type AnchorStore, type Signer } from './core.ts';
import { MemoryStore, LocalSigner } from './memory.ts';

export function serve(deps: { store: AnchorStore; signer: Signer }, port = 0): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => { size += c.length; if (size <= 8192) chunks.push(c); });
    req.on('end', async () => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const r = await handle({
        method: req.method ?? 'GET', path: url.pathname, query: url.searchParams,
        headers: req.headers as Record<string, string | undefined>, body: size ? (size > 8192 ? 'x'.repeat(8193) : Buffer.concat(chunks).toString('utf8')) : null,
      }, deps);
      res.writeHead(r.status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(r.body));
    });
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => {
    const a = server.address();
    resolve({ server, url: `http://127.0.0.1:${typeof a === 'object' && a ? a.port : port}` });
  }));
}

if (import.meta.main) {
  const { values } = parseArgs({ options: { memory: { type: 'boolean', default: false }, port: { type: 'string', default: '8787' }, device: { type: 'string', default: 'dev-device' } } });
  let deps: { store: AnchorStore; signer: Signer };
  if (values.memory) {
    const store = new MemoryStore();
    const token = randomBytes(32).toString('hex');
    store.devices.set(values.device!, sha256(token));
    deps = { store, signer: new LocalSigner() };
    console.log(`device token file contents:\n${JSON.stringify({ device_id: values.device, token })}`);
  } else {
    deps = (await import('./aws.ts')).fromEnv();
  }
  const { url } = await serve(deps, Number(values.port));
  console.log(`anchor receiver listening on ${url}`);
}
