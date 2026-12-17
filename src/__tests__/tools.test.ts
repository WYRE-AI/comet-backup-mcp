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
      'comet_backup_list_organizations',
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

  it('returns plaintext job logs without JSON parsing and truncates large ones', async () => {
    stubPublicDns();
    lockGatewayMode();
    const toolset = buildToolset(new Set(['read', 'admin']));

    vi.stubGlobal('fetch', vi.fn(async () => textResponse('Backup completed\n')));
    const plain = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_job_log', { jobId: 'job-1' }),
    );
    expect(plain.isError).toBeFalsy();
    expect(textOf(plain)).toBe('Backup completed\n');

    const huge = 'x'.repeat(50_000);
    vi.stubGlobal('fetch', vi.fn(async () => textResponse(huge)));
    process.env.COMET_MAX_JOB_LOG_CHARS = '1000';
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_job_log', { jobId: 'job-1' }),
    );
    delete process.env.COMET_MAX_JOB_LOG_CHARS;
    expect(result.isError).toBeFalsy();
    expect(textOf(result)).toContain('truncated');
    expect(JSON.parse(textOf(result)).log).toHaveLength(1000);
  });

  it('forwards the Simple boolean for server stats', async () => {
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

    const missing = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_server_stats', {}),
    );
    expect(missing.isError).toBe(true);
    expect(textOf(missing)).toContain('Missing required boolean argument: Simple');
    expect(fetchMock).not.toHaveBeenCalled();

    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_server_stats', { Simple: false }),
    );
    expect(result.isError).toBeFalsy();
    const call = fetchMock.mock.calls[0] as unknown as [string | URL | Request, RequestInit];
    const body = String(call[1]?.body);
    expect(body).toContain('Simple=false');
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

  it('projects get_storage_bucket through an allow-list that drops ReadWriteKey and unknown fields', async () => {
    stubPublicDns();
    lockGatewayMode();
    const bucketKey = 'bucket-readwrite-key-distinct-from-connection-token';
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        BucketID: 'bucket-1',
        OrganizationID: 'org-1',
        CreateTime: 1_700_000_000,
        ReadWriteKey: bucketKey,
        ReadWriteKeyFormat: 1,
        Size: {
          Size: 4096,
          MeasureStarted: 1_700_000_100,
          MeasureCompleted: 1_700_000_200,
          NestedSecret: 'size-nested-secret',
        },
        PartnerKey: 'org-partner-key-should-drop',
        PrivateKey: 'org-private-key-should-drop',
        AccessToken: 'access-token-should-drop',
        SessionPassword: 'session-password-should-drop',
        FutureUnknownField: 'future-unknown-should-drop',
        MysteryBlob: { Secret: 'mystery-blob-secret' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_storage_bucket', { bucketId: 'bucket-1' }),
    );

    expect(result.isError).toBeFalsy();
    const output = textOf(result);
    expect(JSON.parse(output)).toEqual({
      BucketID: 'bucket-1',
      OrganizationID: 'org-1',
      CreateTime: 1_700_000_000,
      ReadWriteKeyFormat: 1,
      Size: {
        Size: 4096,
        MeasureStarted: 1_700_000_100,
        MeasureCompleted: 1_700_000_200,
      },
    });
    for (const secret of [
      bucketKey,
      'org-partner-key-should-drop',
      'org-private-key-should-drop',
      'access-token-should-drop',
      'session-password-should-drop',
      'future-unknown-should-drop',
      'mystery-blob-secret',
      'size-nested-secret',
    ]) {
      expect(output).not.toContain(secret);
    }
    // Quote the ReadWriteKey key so ReadWriteKeyFormat (allow-listed) is not a false positive.
    expect(output).not.toContain('"ReadWriteKey"');
    for (const secretKey of [
      'PartnerKey',
      'PrivateKey',
      'AccessToken',
      'SessionPassword',
      'FutureUnknownField',
      'MysteryBlob',
      'NestedSecret',
    ]) {
      expect(output).not.toContain(secretKey);
    }
  });

  it('projects list_storage_buckets dictionary entries through the same allow-list', async () => {
    stubPublicDns();
    lockGatewayMode();
    const fetchMock = vi.fn(async (_input: string | URL | Request, _init?: RequestInit) =>
      jsonResponse({
        'bucket-guid-1': {
          OrganizationID: 'org-1',
          CreateTime: 1_700_000_000,
          ReadWriteKey: 'list-bucket-readwrite-secret',
          ReadWriteKeyFormat: 2,
          ApiKey: 'list-bucket-api-key-secret',
          UnknownExtra: 'list-bucket-unknown-secret',
        },
        'bucket-guid-2': {
          OrganizationID: 'org-2',
          CreateTime: 1_700_000_500,
          ReadWriteKey: 'second-bucket-readwrite-secret',
          ClientSecret: 'list-bucket-client-secret',
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_list_storage_buckets', {}),
    );

    expect(result.isError).toBeFalsy();
    const output = textOf(result);
    expect(JSON.parse(output)).toEqual({
      'bucket-guid-1': {
        OrganizationID: 'org-1',
        CreateTime: 1_700_000_000,
        ReadWriteKeyFormat: 2,
      },
      'bucket-guid-2': {
        OrganizationID: 'org-2',
        CreateTime: 1_700_000_500,
      },
    });
    for (const secret of [
      'list-bucket-readwrite-secret',
      'list-bucket-api-key-secret',
      'list-bucket-unknown-secret',
      'second-bucket-readwrite-secret',
      'list-bucket-client-secret',
    ]) {
      expect(output).not.toContain(secret);
    }
    expect(output).not.toContain('"ReadWriteKey"');
    for (const secretKey of ['ApiKey', 'UnknownExtra', 'ClientSecret']) {
      expect(output).not.toContain(secretKey);
    }
    expect(String(fetchMock.mock.calls[0][0])).toContain('/api/v1/admin/storage/list-buckets');
  });

  it('rejects CometAPIResponseMessage error envelopes on list_storage_buckets (2xx body)', async () => {
    stubPublicDns();
    lockGatewayMode();
    const leakyMessage = 'Forbidden; ReadWriteKey=bucket-rw-secret-must-not-leak';
    const fetchMock = vi.fn(async () =>
      jsonResponse({ Status: 403, Message: leakyMessage }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_list_storage_buckets', {}),
    );
    expect(result.isError).toBe(true);
    const output = textOf(result);
    expect(output).toContain('403');
    expect(output).not.toContain(leakyMessage);
    expect(output).not.toContain('bucket-rw-secret-must-not-leak');
    expect(output).not.toContain('Forbidden');
    expect(output).not.toMatch(/^\s*\{\s*\}\s*$/);
  });

  it('rejects CometAPIResponseMessage error envelopes on get_storage_bucket (2xx body)', async () => {
    stubPublicDns();
    lockGatewayMode();
    // Case-insensitive field names as Comet may return them.
    const leakyMessage = 'Forbidden; ReadWriteKey=get-bucket-rw-secret-must-not-leak';
    const fetchMock = vi.fn(async () =>
      jsonResponse({ status: 403, message: leakyMessage }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_storage_bucket', { bucketId: 'bucket-1' }),
    );
    expect(result.isError).toBe(true);
    const output = textOf(result);
    expect(output).toContain('403');
    expect(output).not.toContain(leakyMessage);
    expect(output).not.toContain('get-bucket-rw-secret-must-not-leak');
    expect(output).not.toContain('Forbidden');
  });

  it('get_storage_bucket applies single-record projection when all top-level values are objects', async () => {
    stubPublicDns();
    lockGatewayMode();
    // A keyed map of objects must not be treated as a bucket dictionary for get.
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        Size: {
          Size: 4096,
          MeasureStarted: 1_700_000_100,
          NestedSecret: 'size-nested-must-drop',
        },
        FutureObjectField: {
          ReadWriteKey: 'future-object-readwrite-must-drop',
          OrganizationID: 'must-not-become-bucket-entry',
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_storage_bucket', { bucketId: 'bucket-1' }),
    );
    expect(result.isError).toBeFalsy();
    const output = textOf(result);
    expect(JSON.parse(output)).toEqual({
      Size: {
        Size: 4096,
        MeasureStarted: 1_700_000_100,
      },
    });
    expect(output).not.toContain('FutureObjectField');
    expect(output).not.toContain('future-object-readwrite-must-drop');
    expect(output).not.toContain('must-not-become-bucket-entry');
    expect(output).not.toContain('size-nested-must-drop');
    expect(output).not.toContain('"ReadWriteKey"');
  });

  it('preserves Destinations dictionary keys including __proto__', async () => {
    stubPublicDns();
    lockGatewayMode();
    const destinations = Object.create(null) as Record<string, unknown>;
    destinations['__proto__'] = {
      Description: 'Proto vault',
      DestinationType: 1,
      Name: 'proto-named',
      AZBAccountKey: 'must-not-leak',
    };
    destinations['guid-normal'] = {
      Description: 'Normal vault',
      DestinationType: 2,
      Name: 'normal',
    };
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        User: {
          Username: 'comet-user',
          Destinations: destinations,
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_get_user', { username: 'comet-user' }),
    );
    expect(result.isError).toBeFalsy();
    const output = textOf(result);
    // JSON.parse drops "__proto__"; assert on the serialized allow-listed payload.
    expect(output).toContain('"__proto__"');
    expect(output).toContain('Proto vault');
    expect(output).toContain('proto-named');
    expect(output).toContain('guid-normal');
    expect(output).toContain('Normal vault');
    expect(output).not.toContain('must-not-leak');
    expect(output).not.toContain('AZBAccountKey');
  });

  it('projects list_policies id→name maps as strings', async () => {
    stubPublicDns();
    lockGatewayMode();
    const fetchMock = vi.fn(async (_input: string | URL | Request, _init?: RequestInit) =>
      jsonResponse({
        'policy-guid-1': 'Daily backups',
        'policy-guid-2': 'Weekly backups',
        'policy-guid-num': 42,
        'policy-guid-null': null,
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_list_policies', {}),
    );
    expect(result.isError).toBeFalsy();
    expect(JSON.parse(textOf(result))).toEqual({
      'policy-guid-1': 'Daily backups',
      'policy-guid-2': 'Weekly backups',
    });
    expect(String(fetchMock.mock.calls[0][0])).toContain('/api/v1/admin/policies/list');
  });

  it('projects list_policies GroupPolicy objects through an allow-list and drops Policy/UserPolicy', async () => {
    stubPublicDns();
    lockGatewayMode();
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        'policy-guid-1': {
          PolicyID: 'policy-guid-1',
          Name: 'Daily backups',
          Description: 'Nightly MSP policy',
          OrganizationID: 'org-1',
          DefaultPolicy: true,
          CreatedAt: '2026-01-01T00:00:00Z',
          UpdatedAt: '2026-02-01T00:00:00Z',
          Policy: {
            Password: 'policy-password-secret',
            TOTPKey: 'policy-totp-secret',
            Nested: { Token: 'policy-token-secret' },
          },
          UserPolicy: {
            Password: 'userpolicy-password-secret',
          },
          UnknownBlob: { Secret: 'policy-unknown-secret' },
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const toolset = buildToolset(new Set(['read', 'admin']));
    const result = await runWithCredentials(
      { serverUrl: FAKE_SERVER_URL, username: FAKE_USERNAME, apiToken: FAKE_TOKEN },
      () => toolset.dispatch('comet_backup_list_policies', {}),
    );
    expect(result.isError).toBeFalsy();
    expect(JSON.parse(textOf(result))).toEqual({
      'policy-guid-1': {
        PolicyID: 'policy-guid-1',
        Name: 'Daily backups',
        Description: 'Nightly MSP policy',
        OrganizationID: 'org-1',
        DefaultPolicy: true,
        CreatedAt: '2026-01-01T00:00:00Z',
        UpdatedAt: '2026-02-01T00:00:00Z',
      },
    });
    const output = textOf(result);
    for (const secret of [
      'policy-password-secret',
      'policy-totp-secret',
      'policy-token-secret',
      'userpolicy-password-secret',
      'policy-unknown-secret',
    ]) {
      expect(output).not.toContain(secret);
    }
    for (const key of ['UserPolicy', 'UnknownBlob', 'Password', 'TOTPKey']) {
      expect(output).not.toContain(key);
    }
    // "Policy" key alone is too ambiguous in JSON; ensure nested Policy object is gone
    expect(output).not.toContain('"Policy"');
  });
});
