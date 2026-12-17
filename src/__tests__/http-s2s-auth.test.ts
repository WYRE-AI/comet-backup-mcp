import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { promises as dns } from 'node:dns';
import { resetGatewayLock } from '../config.js';
import { resolveHttpConfig, s2sSecretProblem, startHttpServer, StartupError, type HttpConfig } from '../http.js';
import { S2S_HEADER } from '../s2s-verify.js';
import { resetToolsets } from '../tools/index.js';
import {
  FAKE_S2S_SECRET,
  FAKE_SERVER_URL,
  FAKE_TOKEN,
  FAKE_USERNAME,
  gatewayHeaders,
  jsonResponse,
  mintS2s,
  TOOL_COUNT,
} from './helpers.js';

const ENV_KEYS = [
  'AUTH_MODE',
  'CONDUIT_S2S_SECRET',
  'MCP_ALLOW_INSECURE_DEV',
  'MCP_HTTP_HOST',
  'MCP_HTTP_PORT',
  'MCP_ALLOWED_HOSTS',
  'COMET_SERVER_URL',
  'COMET_USERNAME',
  'COMET_API_TOKEN',
  'COMET_TOOL_TIERS',
];
const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));
const servers: Server[] = [];
const realFetch = globalThis.fetch;

beforeEach(() => {
  for (const k of ENV_KEYS) delete process.env[k];
});

afterEach(async () => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  resetGatewayLock();
  resetToolsets();
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

async function listen(overrides: Partial<HttpConfig> = {}): Promise<number> {
  const config: HttpConfig = {
    s2sSecret: FAKE_S2S_SECRET,
    host: '127.0.0.1',
    port: 0,
    authMode: 'gateway',
    allowedHosts: null,
    ...overrides,
  };
  const server = await startHttpServer(config);
  servers.push(server);
  return (server.address() as AddressInfo).port;
}

function post(port: number, body: string, headers: Record<string, string> = {}) {
  return realFetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...headers,
    },
    body,
  });
}

describe('resolveHttpConfig', () => {
  it('refuses empty CONDUIT_S2S_SECRET', () => {
    expect(() =>
      resolveHttpConfig({ MCP_TRANSPORT: 'http', AUTH_MODE: 'gateway', MCP_HTTP_HOST: '0.0.0.0' }),
    ).toThrow(/CONDUIT_S2S_SECRET is empty/);
  });

  it.each([
    ['changeme', /placeholder/],
    ['replace-with-a-real-secret-0123456789abcdef', /placeholder/],
    ['a'.repeat(64), /repeated/],
  ])('refuses weak secret %j', (secret, why) => {
    expect(s2sSecretProblem(secret)).toMatch(why);
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: secret, AUTH_MODE: 'gateway' })).toThrow(StartupError);
  });
});

describe('HTTP S2S + gateway', () => {
  it('serves /health without auth', async () => {
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; mode: string };
    expect(body.status).toBe('ok');
    expect(body.mode).toBe('gateway');
  });

  it('rejects /mcp without S2S header', async () => {
    const port = await listen();
    const res = await post(port, JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }), gatewayHeaders);
    expect(res.status).toBe(401);
  });

  it('rejects /mcp with placeholder-signed attempts when secret is real but header missing', async () => {
    const port = await listen();
    const res = await post(
      port,
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      { ...gatewayHeaders, [S2S_HEADER]: 't=1,v1=00' },
    );
    expect(res.status).toBe(401);
  });

  it('rejects missing credential headers even with valid S2S', async () => {
    const port = await listen();
    const res = await post(port, JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }), {
      [S2S_HEADER]: mintS2s(FAKE_S2S_SECRET),
    });
    expect(res.status).toBe(401);
  });

  it('lists tools with valid S2S + gateway credentials', async () => {
    const port = await listen();
    const res = await post(port, JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }), {
      ...gatewayHeaders,
      [S2S_HEADER]: mintS2s(FAKE_S2S_SECRET),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { result: { tools: Array<{ name: string }> } };
    expect(body.result.tools).toHaveLength(TOOL_COUNT);
  });

  it('tool call uses request-scoped credentials against mocked upstream', async () => {
    vi.spyOn(dns, 'resolve4').mockResolvedValue(['8.8.8.8']);
    vi.spyOn(dns, 'resolve6').mockRejectedValue(Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }));
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        const url = new URL(String(input));
        if (url.hostname === '127.0.0.1') return realFetch(input, init);
        return jsonResponse({ users: ['alice'] });
      }),
    );

    const port = await listen();
    const res = await post(
      port,
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'comet_backup_list_users', arguments: {} },
      }),
      { ...gatewayHeaders, [S2S_HEADER]: mintS2s(FAKE_S2S_SECRET) },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { result: { content: Array<{ text: string }>; isError?: boolean } };
    expect(body.result.isError).toBeFalsy();
    const text = body.result.content[0]?.text ?? '';
    expect(text).toContain('alice');
  });
});
