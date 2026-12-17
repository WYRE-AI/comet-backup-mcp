import { afterEach, describe, expect, it, vi } from 'vitest';
import { promises as dns } from 'node:dns';
import { cometPost, resolveCredentials, runWithCredentials, validateCredentialShapes } from '../client.js';
import { lockGatewayMode, resetGatewayLock } from '../config.js';
import { FAKE_SERVER_URL, FAKE_TOKEN, FAKE_USERNAME, jsonResponse, textResponse } from './helpers.js';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  resetGatewayLock();
  delete process.env.AUTH_MODE;
  delete process.env.COMET_SERVER_URL;
  delete process.env.COMET_USERNAME;
  delete process.env.COMET_API_TOKEN;
});

function stubPublicDns() {
  vi.spyOn(dns, 'resolve4').mockResolvedValue(['8.8.8.8']);
  vi.spyOn(dns, 'resolve6').mockRejectedValue(Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }));
}

describe('credentials', () => {
  it('validateCredentialShapes requires all fields', () => {
    expect(() => validateCredentialShapes({ serverUrl: '', username: 'a', apiToken: 'b' })).toThrow(/serverUrl/i);
    expect(() =>
      validateCredentialShapes({ serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN }),
    ).not.toThrow();
  });

  it('gateway mode never falls back to env', () => {
    lockGatewayMode();
    process.env.COMET_SERVER_URL = FAKE_SERVER_URL;
    process.env.COMET_USERNAME = FAKE_USERNAME;
    process.env.COMET_API_TOKEN = FAKE_TOKEN;
    expect(() => resolveCredentials()).toThrow(/Gateway mode/);
  });

  it('runWithCredentials scopes request credentials', () => {
    lockGatewayMode();
    const creds = { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN };
    expect(runWithCredentials(creds, () => resolveCredentials())).toEqual(creds);
  });
});

describe('cometPost', () => {
  const creds = { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN };

  it('form-posts AuthType=Token and refuses redirects', async () => {
    stubPublicDns();
    const fetchMock = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      expect(init?.redirect).toBe('manual');
      expect(init?.method).toBe('POST');
      const body = String(init?.body);
      expect(body).toContain('AuthType=Token');
      expect(body).toContain(`Username=${encodeURIComponent(FAKE_USERNAME)}`);
      expect(body).toContain(`Password=${encodeURIComponent(FAKE_TOKEN)}`);
      return jsonResponse({ Version: '26.5.5' });
    });
    vi.stubGlobal('fetch', fetchMock);

    const result = await cometPost(creds, { path: '/api/v1/admin/meta/version' });
    expect(result).toEqual({ Version: '26.5.5' });
    expect(fetchMock).toHaveBeenCalledOnce();
    const calledUrl = String(fetchMock.mock.calls[0][0]);
    expect(calledUrl).toBe(`${FAKE_SERVER_URL}/api/v1/admin/meta/version`);
  });

  it('rejects SSRF-unsafe serverUrl before fetch', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    await expect(
      cometPost({ ...creds, serverUrl: 'https://169.254.169.254' }, { path: '/api/v1/admin/meta/version' }),
    ).rejects.toThrow(/non-public/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects upstream redirects', async () => {
    stubPublicDns();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/' } })),
    );
    await expect(cometPost(creds, { path: '/api/v1/admin/list-users' })).rejects.toThrow(/redirect/i);
  });

  it('refuses paths outside /api/v1/', async () => {
    await expect(cometPost(creds, { path: '/admin/list-users' })).rejects.toThrow(/outside \/api\/v1/i);
  });

  it('maps 401 into a credential hint without echoing the token', async () => {
    stubPublicDns();
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ Message: 'bad' }, 401)));
    await expect(cometPost(creds, { path: '/api/v1/admin/list-users' })).rejects.toThrow(/API token/i);
  });

  it('returns text responses without JSON parsing', async () => {
    stubPublicDns();
    vi.stubGlobal('fetch', vi.fn(async () => textResponse('Backup completed')));
    await expect(
      cometPost(creds, { path: '/api/v1/admin/get-job-log', fields: { JobID: 'job-1' }, responseMode: 'text' }),
    ).resolves.toBe('Backup completed');
  });

  it('redacts environment credentials from vendor errors', async () => {
    stubPublicDns();
    process.env.COMET_SERVER_URL = FAKE_SERVER_URL;
    process.env.COMET_USERNAME = FAKE_USERNAME;
    process.env.COMET_API_TOKEN = FAKE_TOKEN;
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({ Message: `Comet rejected ${FAKE_TOKEN}` }, 401)));
    await expect(cometPost(creds, { path: '/api/v1/admin/list-users' })).rejects.toThrow(/\[REDACTED\]/);
  });

  it('keeps the dispatcher alive until the response body is consumed', async () => {
    stubPublicDns();
    const { Agent } = await import('undici');
    const order: string[] = [];
    const closeSpy = vi.spyOn(Agent.prototype, 'close').mockImplementation(async () => {
      order.push('close');
    });
    const destroySpy = vi.spyOn(Agent.prototype, 'destroy').mockImplementation(async () => {
      order.push('destroy');
    });

    // highWaterMark: 0 + pull records consumption (not enqueue-time production).
    const stream = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          order.push('body');
          controller.enqueue(new TextEncoder().encode('{"ok":true}'));
          controller.close();
        },
      },
      { highWaterMark: 0 },
    );
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(stream, { status: 200, headers: { 'content-type': 'application/json' } })),
    );

    await expect(cometPost(creds, { path: '/api/v1/admin/list-users' })).resolves.toEqual({ ok: true });
    expect(order.indexOf('body')).toBeGreaterThanOrEqual(0);
    expect(order.indexOf('close')).toBeGreaterThan(order.indexOf('body'));
    closeSpy.mockRestore();
    destroySpy.mockRestore();
  });


});
