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
  it('projects get_user Destinations as a GUID-keyed dictionary through the allow-list', async () => {
    stubPublicDns();
    lockGatewayMode();
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        User: {
          Username: 'comet-user',
          Emails: ['comet-user@example.com', 'ops@example.com'],
          IsSuspended: false,
          GroupID: 'group-1',
          PolicyID: 'policy-1',
          AccountName: 'Acme',
          Policies: [{ PolicyName: 'daily', GroupName: 'production', Secrets: { Nested: 'policy-secret' } }],
          Destinations: {
            'guid-vault-aws': {
              Description: 'Acme AWS vault',
              DestinationType: 1003,
              Name: 'Acme AWS',
              Type: 'S3',
              AZBAccountKey: 'azb-secret-value',
              CometBucketKey: 'comet-secret-value',
              EncryptedEncryptionKey: 'encrypted-secret-value',
              PrivateKey: 'connectwise-secret-value',
              TOTPKey: 'totp-secret-value',
              UnknownSecret: 'unknown-secret-value',
              // Allow-listed name holding an object must be dropped (primitives only).
              Provider: { NestedSecret: 'provider-object-secret' },
            },
            'guid-vault-b2': {
              Description: 'Acme B2 vault',
              DestinationType: 1006,
              Name: 'Acme B2',
              Type: 'B2',
              Key: 'b2-secret-value',
              AppKey: 'app-secret-value',
              BucketKey: 'bucket-secret-value',
            },
          },
          AccountKey: 'account-secret-value',
          RawSecrets: { Hidden: 'raw-secret-value' },
          // Allow-listed name holding an object must be dropped.
          Status: { Nested: 'status-object-secret' },
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_user', { username: 'comet-user' }),
    );

    const output = textOf(result);
    expect(result.isError).toBeFalsy();
    const projected = JSON.parse(output) as {
      User: {
        Destinations: Record<string, Record<string, unknown>>;
        Status?: unknown;
      };
    };
    expect(projected.User.Destinations).toEqual({
      'guid-vault-aws': {
        Description: 'Acme AWS vault',
        DestinationType: 1003,
        Name: 'Acme AWS',
        Type: 'S3',
      },
      'guid-vault-b2': {
        Description: 'Acme B2 vault',
        DestinationType: 1006,
        Name: 'Acme B2',
        Type: 'B2',
      },
    });
    expect(projected.User.Status).toBeUndefined();
    for (const secret of [
      'azb-secret-value',
      'comet-secret-value',
      'encrypted-secret-value',
      'connectwise-secret-value',
      'totp-secret-value',
      'b2-secret-value',
      'app-secret-value',
      'bucket-secret-value',
      'account-secret-value',
      'raw-secret-value',
      'unknown-secret-value',
      'provider-object-secret',
      'status-object-secret',
      'policy-secret',
    ]) {
      expect(output).not.toContain(secret);
    }
    for (const secretKey of [
      'AZBAccountKey',
      'Key',
      'AppKey',
      'CometBucketKey',
      'EncryptedEncryptionKey',
      'PrivateKey',
      'TOTPKey',
      'AccountKey',
      'UnknownSecret',
      'RawSecrets',
      'NestedSecret',
    ]) {
      expect(output).not.toContain(secretKey);
    }
    expect(output).toContain('comet-user');
    expect(output).toContain('comet-user@example.com');
    expect(output).toContain('ops@example.com');
    expect(output).toContain('group-1');
    expect(output).toContain('policy-1');
    expect(output).toContain('daily');
    expect(output).toContain('production');
    expect(output).toContain('guid-vault-aws');
    expect(output).toContain('guid-vault-b2');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('projects list_organizations through an allow-list that drops PSA credentials', async () => {
    stubPublicDns();
    lockGatewayMode();
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        'org-guid-1': {
          OrganizationID: 'org-guid-1',
          Name: 'Acme MSP',
          Hosts: ['acme.example.com', 'backup.acme.example.com'],
          IsSuspended: false,
          DeviceCount: 34,
          // Allow-listed name holding an object must be dropped (primitives only).
          UserCount: { Nested: 'should-drop-object-on-allowlisted-name' },
          PSAConfigs: [
            {
              PartnerKey: 'psa-partner-key-secret',
              ConnectWise: { PrivateKey: 'cw-private-key-secret', Company: 'Acme' },
              CustomHeaders: {
                Authorization: 'Bearer psa-header-secret',
                'X-Api-Key': 'custom-header-secret',
              },
              NinjaOne: { ClientSecret: 'ninja-client-secret', RefreshToken: 'ninja-refresh-secret' },
            },
          ],
          Email: {
            SMTPPassword: 'smtp-password-secret',
            FromAddress: 'noreply@acme.example.com',
          },
          WebhookOptions: {
            Headers: { Authorization: 'Bearer webhook-secret' },
            URL: 'https://hooks.example.com/comet',
          },
          RemoteStorage: [{ Password: 'remote-storage-secret', Path: '/vaults' }],
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_list_organizations', {}),
    );

    const output = textOf(result);
    expect(result.isError).toBeFalsy();
    expect(JSON.parse(output)).toEqual({
      'org-guid-1': {
        OrganizationID: 'org-guid-1',
        Name: 'Acme MSP',
        Hosts: ['acme.example.com', 'backup.acme.example.com'],
        IsSuspended: false,
        DeviceCount: 34,
      },
    });
    for (const secret of [
      'psa-partner-key-secret',
      'cw-private-key-secret',
      'psa-header-secret',
      'custom-header-secret',
      'ninja-client-secret',
      'ninja-refresh-secret',
      'smtp-password-secret',
      'webhook-secret',
      'remote-storage-secret',
      'should-drop-object-on-allowlisted-name',
    ]) {
      expect(output).not.toContain(secret);
    }
    for (const secretKey of [
      'PSAConfigs',
      'PartnerKey',
      'PrivateKey',
      'CustomHeaders',
      'ClientSecret',
      'RefreshToken',
      'SMTPPassword',
      'WebhookOptions',
      'RemoteStorage',
      'UserCount',
    ]) {
      expect(output).not.toContain(secretKey);
    }
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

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
