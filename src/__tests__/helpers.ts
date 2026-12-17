import { createHmac } from 'node:crypto';

export const FAKE_S2S_SECRET = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678abcdef90fedcba0987654321';
export const FAKE_TOKEN = 'comet-test-api-token-not-real-0123456789';
export const FAKE_USERNAME = 'api-admin';
export const FAKE_SERVER_URL = 'https://acme.offsitenetwork.net';

export const TOOL_COUNT = 14;

export function mintS2s(secret: string, t = Math.floor(Date.now() / 1000)): string {
  return `t=${t},v1=${createHmac('sha256', secret).update(`t=${t}`).digest('hex')}`;
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

export function textResponse(body: string, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/plain', ...headers },
  });
}

export function textOf(result: { content: Array<{ type: string; text?: string }> }): string {
  const block = result.content[0];
  if (!block || block.type !== 'text' || typeof block.text !== 'string') {
    throw new Error('expected text content');
  }
  return block.text;
}

export const gatewayHeaders = {
  'x-comet-server-url': FAKE_SERVER_URL,
  'x-comet-username': FAKE_USERNAME,
  'x-comet-api-token': FAKE_TOKEN,
};
