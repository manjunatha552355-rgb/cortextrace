// A fake AWS KMS for tests: JSON 1.1 over HTTP, GetPublicKey and Sign for Ed25519 keys (ECC_NIST_EDWARDS25519,
// ED25519_SHA_512, MessageType RAW). It verifies the SigV4 Authorization header with the account's secret, so the
// server's request signing is checked, and answers with KMS's own error shapes. No real credential is involved.
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, createPublicKey, sign, type KeyObject } from 'node:crypto';
import { sigv4 } from '../server/signer.ts';

export const KMS_TEST_CREDS = { accessKeyId: 'AKIATESTTESTTESTTEST', secretAccessKey: 'test-secret-not-a-real-credential-0000000000' };
export interface FakeKms {
  url: string;
  calls: { target: string; keyId: string }[];
  /** replace the key behind an id (alias re-pointed) */
  rekey(keyId: string): void;
  /** make Sign answer with a signature from a different key */
  corruptSignatures: boolean;
  keySpec: string;
  has(keyId: string): boolean;
  publicRaw(keyId: string): string;
  close(): Promise<void>;
}
export async function fakeKms(o: { autoCreate?: boolean; region?: string; sessionToken?: string } = {}): Promise<FakeKms> {
  const keys = new Map<string, KeyObject>();
  const other = generateKeyPairSync('ed25519').privateKey;
  const region = o.region ?? 'eu-west-1';
  const s: FakeKms = {
    url: '', calls: [], corruptSignatures: false, keySpec: 'ECC_NIST_EDWARDS25519',
    rekey: (id) => void keys.set(id, generateKeyPairSync('ed25519').privateKey),
    has: (id) => keys.has(id),
    publicRaw: (id) => createPublicKey(keys.get(id)!).export({ format: 'der', type: 'spki' }).subarray(12).toString('base64'),
    close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }),
  };
  const fail = (res: import('node:http').ServerResponse, code: number, type: string, message: string) => res.writeHead(code, { 'content-type': 'application/x-amz-json-1.1' }).end(JSON.stringify({ __type: type, message }));
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const h = req.headers;
      const amz = String(h['x-amz-date'] ?? '');
      const skew = Math.abs(Date.parse(amz.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6Z')) - Date.now());
      if (!(skew < 300_000)) return fail(res, 403, 'InvalidSignatureException', 'Signature expired');
      const url = new URL(`http://${h.host}${req.url}`);
      const signed = /SignedHeaders=([^,]+)/.exec(String(h.authorization))?.[1]?.split(';') ?? [];
      if (!signed.includes('host') || !signed.includes('x-amz-date') || !signed.includes('x-amz-target') || !signed.includes('content-type')) return fail(res, 403, 'IncompleteSignatureException', 'required headers are not signed');
      const want = sigv4({ method: req.method!, url, region, service: 'kms', creds: { ...KMS_TEST_CREDS, sessionToken: o.sessionToken }, body,
        headers: Object.fromEntries(signed.filter((n) => !['host', 'x-amz-date', 'x-amz-security-token'].includes(n)).map((n) => [n, String(h[n])])), now: Date.parse(amz.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6Z')) });
      if (want.authorization !== h.authorization) return fail(res, 403, 'InvalidSignatureException', 'The request signature we calculated does not match the signature you provided.');
      if (h['content-type'] !== 'application/x-amz-json-1.1') return fail(res, 400, 'SerializationException', 'content type');
      const target = String(h['x-amz-target']).replace('TrentService.', '');
      let j: any;
      try { j = JSON.parse(body.toString('utf8')); } catch { return fail(res, 400, 'SerializationException', 'bad json'); }
      s.calls.push({ target, keyId: j.KeyId });
      if (!keys.has(j.KeyId)) { if (o.autoCreate) keys.set(j.KeyId, generateKeyPairSync('ed25519').privateKey); else return fail(res, 400, 'NotFoundException', `Key '${j.KeyId}' does not exist`); }
      const key = keys.get(j.KeyId)!;
      const ok = (x: unknown) => res.writeHead(200, { 'content-type': 'application/x-amz-json-1.1' }).end(JSON.stringify(x));
      if (target === 'GetPublicKey') return ok({ KeyId: j.KeyId, KeySpec: s.keySpec, KeyUsage: 'SIGN_VERIFY', SigningAlgorithms: ['ED25519_SHA_512', 'ED25519_PH_SHA_512'], PublicKey: createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64') });
      if (target === 'Sign') {
        if (j.MessageType !== 'RAW' || j.SigningAlgorithm !== 'ED25519_SHA_512') return fail(res, 400, 'ValidationException', 'unsupported algorithm for this key');
        return ok({ KeyId: j.KeyId, SigningAlgorithm: j.SigningAlgorithm, Signature: sign(null, Buffer.from(j.Message, 'base64'), s.corruptSignatures ? other : key).toString('base64') });
      }
      return fail(res, 400, 'UnknownOperationException', target);
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  s.url = `http://127.0.0.1:${(server.address() as { port: number }).port}/`;
  return s;
}
