import { afterEach, describe, expect, it, vi } from 'vitest';
import { promises as dns } from 'node:dns';
import { runWithCredentials } from '../client.js';
import { resetGatewayLock, lockGatewayMode } from '../config.js';
import { ALL_TOOL_DEFS, buildToolset, resetToolsets } from '../tools/index.js';
import { TOOL_NAMES } from '../tools/catalog.js';
import { FAKE_SERVER_URL, FAKE_TOKEN, FAKE_USERNAME, jsonResponse, textOf, textResponse, TOOL_COUNT } from './helpers.js';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  resetGatewayLock();
  resetToolsets();
});

function stubPublicDns() {
  vi.spyOn(dns, 'resolve4').mockResolvedValue(['8.8.8.8']);
  vi.spyOn(dns, 'resolve6').mockRejectedValue(Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }));
}

describe('tool catalog', () => {
  it(`exposes ${TOOL_COUNT} non-mutating tools with Jev tiers`, () => {
    expect(ALL_TOOL_DEFS).toHaveLength(TOOL_COUNT);
    expect(TOOL_NAMES).toHaveLength(TOOL_COUNT);
    const admin = new Set([
      'comet_backup_list_users',
      'comet_backup_get_user',
      'comet_backup_get_job_log',
    ]);
    for (const def of ALL_TOOL_DEFS) {
      expect(admin.has(def.tool.name) ? 'admin' : 'read').toBe(def.tier);
      expect(def.tool.annotations?.readOnlyHint).toBe(true);
      expect(def.tool.annotations?.destructiveHint).toBe(false);
      expect(def.tool.name.startsWith('comet_backup_')).toBe(true);
    }
  });
});

describe('tool dispatch', () => {
  it('calls the mapped Comet endpoint for server_info', async () => {
    stubPublicDns();
    lockGatewayMode();
    const urls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL | Request) => {
        urls.push(String(input));
        return jsonResponse({ Version: '26.9.0' });
      }),
    );

    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_server_info', {}),
    );

    expect(result.isError).toBeFalsy();
    expect(textOf(result)).toContain('26.9.0');
    expect(urls.some((u) => u.includes('/api/v1/admin/meta/version'))).toBe(true);
  });

  it('returns SSRF errors as tool errors without calling upstream for private IPs', async () => {
    lockGatewayMode();
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: 'https://127.0.0.1', username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_list_users', {}),
    );
    expect(result.isError).toBe(true);
    expect(textOf(result)).toMatch(/non-public|https|Invalid/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('truncates large job logs', async () => {
    stubPublicDns();
    lockGatewayMode();
    const huge = 'x'.repeat(50_000);
    vi.stubGlobal('fetch', vi.fn(async () => textResponse(huge)));
    process.env.COMET_MAX_JOB_LOG_CHARS = '1000';
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_job_log', { jobId: 'job-1' }),
    );
    delete process.env.COMET_MAX_JOB_LOG_CHARS;
    expect(result.isError).toBeFalsy();
    expect(textOf(result)).toContain('truncated');
  });

  it('requires the Simple parameter for server stats', async () => {
    stubPublicDns();
    lockGatewayMode();
    const fetchMock = vi.fn(async () => jsonResponse({ Version: '26.9.0' }));
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));

    const stats = ALL_TOOL_DEFS.find((tool) => tool.tool.name === 'comet_backup_server_stats');
    expect(stats?.tool.inputSchema.required).toEqual(['Simple']);
    expect(stats?.tool.inputSchema.properties).toMatchObject({
      Simple: { type: 'boolean' },
    });

    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_server_stats', {}),
    );
    expect(result.isError).toBeFalsy();
    const call = fetchMock.mock.calls[0] as unknown as [string | URL | Request, RequestInit];
    const body = String(call[1]?.body);
    expect(body).toContain('Simple=true');
  });

  it('rejects non-number date arguments before calling Comet', async () => {
    stubPublicDns();
    lockGatewayMode();
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));

    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_list_jobs_for_date_range', {
        start: false,
        end: [],
      }),
    );
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain('Argument start must be a finite number.');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('redacts storage bucket credentials from responses', async () => {
    stubPublicDns();
    lockGatewayMode();
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        BucketID: 'bucket-1',
        ReadWriteKey: FAKE_TOKEN,
        ReadWriteKeyFormat: 'AES-256-GCM',
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_storage_bucket', { bucketId: 'bucket-1' }),
    );

    expect(result.isError).toBeFalsy();
    expect(textOf(result)).not.toContain(FAKE_TOKEN);
    expect(textOf(result)).toContain('[REDACTED]');
  });
});
