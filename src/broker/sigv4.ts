import { createHash, createHmac } from 'node:crypto';

/**
 * AWS Signature Version 4 for the Secrets Manager and STS connectors (item 6, M2-D10: hand-written instead of bundling
 * the AWS SDK into the desktop app). Covers what the connectors send: JSON POSTs and query GETs with a small set of
 * signed headers. Verified against the worked examples in the AWS SigV4 documentation (tests/broker.test.ts).
 */
export interface Credentials { accessKeyId: string; secretAccessKey: string; sessionToken?: string }
export interface SignInput {
  method: string; url: string; region: string; service: string; body?: string;
  headers?: Record<string, string>; amzDate?: string; credentials: Credentials;
}

const sha256hex = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');
const hmac = (k: Buffer | string, s: string) => createHmac('sha256', k).update(s).digest();

/** RFC 3986 encoding as SigV4 requires (encodeURIComponent leaves !'()* alone). */
const enc = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

export function signingKey(secret: string, date: string, region: string, service: string): Buffer {
  return hmac(hmac(hmac(hmac(`AWS4${secret}`, date), region), service), 'aws4_request');
}

export function canonicalRequest(method: string, url: URL, headers: Record<string, string>, payloadHash: string) {
  const path = url.pathname.split('/').map((seg) => enc(decodeURIComponent(seg))).join('/') || '/';
  const query = [...url.searchParams].map(([k, v]) => [enc(k), enc(v)] as const).sort(([a, x], [b, y]) => (a === b ? (x < y ? -1 : 1) : a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join('&');
  const names = Object.keys(headers).map((h) => h.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v.trim().replace(/\s+/g, ' ')]));
  const canonicalHeaders = names.map((n) => `${n}:${lower[n]}\n`).join('');
  return { text: [method.toUpperCase(), path, query, canonicalHeaders, names.join(';'), payloadHash].join('\n'), signedHeaders: names.join(';') };
}

/** Returns the headers to send (including Authorization and X-Amz-Date). */
export function sign(i: SignInput): Record<string, string> {
  const url = new URL(i.url);
  const amzDate = i.amzDate ?? new Date().toISOString().replace(/[-:]|\.\d{3}/g, '');
  const date = amzDate.slice(0, 8);
  const payloadHash = sha256hex(i.body ?? '');
  const headers: Record<string, string> = { ...(i.headers ?? {}), host: url.host, 'x-amz-date': amzDate };
  if (i.credentials.sessionToken) headers['x-amz-security-token'] = i.credentials.sessionToken;
  const { text, signedHeaders } = canonicalRequest(i.method, url, headers, payloadHash);
  const scope = `${date}/${i.region}/${i.service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256hex(text)].join('\n');
  const signature = createHmac('sha256', signingKey(i.credentials.secretAccessKey, date, i.region, i.service)).update(stringToSign).digest('hex');
  return { ...headers, authorization: `AWS4-HMAC-SHA256 Credential=${i.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}` };
}
