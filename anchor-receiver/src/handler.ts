import { handle } from './core.ts';
import { fromEnv } from './aws.ts';

// API Gateway HTTP API (payload format 2.0) -> core. Deps are created once per Lambda container.
const deps = fromEnv();

interface ApiGatewayV2Event {
  requestContext: { http: { method: string; path: string }; requestId: string };
  rawQueryString?: string;
  headers?: Record<string, string | undefined>;
  body?: string;
  isBase64Encoded?: boolean;
}

export async function handler(event: ApiGatewayV2Event) {
  const body = event.body == null ? null : event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body;
  const res = await handle({
    method: event.requestContext.http.method,
    path: event.requestContext.http.path,
    query: new URLSearchParams(event.rawQueryString ?? ''),
    headers: event.headers ?? {},
    body,
  }, deps);
  // One structured line per request; never logs tokens or bodies.
  console.log(JSON.stringify({ request_id: event.requestContext.requestId, method: event.requestContext.http.method, path: event.requestContext.http.path, status: res.status }));
  return {
    statusCode: res.status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'strict-transport-security': 'max-age=63072000', 'x-content-type-options': 'nosniff' },
    body: JSON.stringify(res.body),
  };
}
