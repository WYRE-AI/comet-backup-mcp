/**
 * v1 read-only MSP tools for the Comet Management Console REST API.
 * Design: Linear WYREAI-1851. Prefix: comet_backup_*.
 *
 * Never expose: Account Portal billing, API token mint/revoke, server
 * shutdown/restart, raw cometd.cfg, credential fields from profiles,
 * restores, deletes, or other write/destructive endpoints.
 */
import { cometPost } from '../client.js';
import { maxJobLogChars, type ToolTier } from '../config.js';
import { ArgumentError, CometApiError } from '../types.js';
import type { ToolArgs, ToolDef } from './types.js';

function requireString(args: ToolArgs, key: string): string {
  const v = args[key];
  if (typeof v !== 'string' || !v.trim()) {
    throw new ArgumentError(`Missing required string argument: ${key}`);
  }
  if (v.length > 1024) throw new ArgumentError(`Argument ${key} is too long.`);
  return v.trim();
}

function optionalString(args: ToolArgs, key: string): string | undefined {
  const v = args[key];
  if (v === undefined || v === null || v === '') return undefined;
  if (typeof v !== 'string') throw new ArgumentError(`Argument ${key} must be a string.`);
  if (v.length > 1024) throw new ArgumentError(`Argument ${key} is too long.`);
  return v.trim();
}

function optionalNumber(args: ToolArgs, key: string): number | undefined {
  const v = args[key];
  if (v === undefined || v === null || v === '') return undefined;
  if (typeof v !== 'number' || !Number.isFinite(v)) {
    throw new ArgumentError(`Argument ${key} must be a finite number.`);
  }
  return v;
}

function requireBoolean(args: ToolArgs, key: string): boolean {
  const v = args[key];
  if (typeof v !== 'boolean') {
    throw new ArgumentError(`Missing required boolean argument: ${key}`);
  }
  return v;
}

const SAFE_USER_FIELDS = new Set([
  'userid',
  'user',
  'targetuser',
  'username',
  'emailaddress',
  'email',
  'emails',
  'accountname',
  'displayname',
  'status',
  'isenabled',
  'enabled',
  'issuspended',
  'createdat',
  'updatedat',
  'lastloginat',
  'accountid',
  'customerid',
  'organizationid',
  'groupid',
  'policyid',
  'userstatus',
  'accountstatus',
  'totalusers',
  'policyname',
  'policies',
  'policynames',
  'groupname',
  'groups',
  'groupnames',
  'usercount',
  'destinationcount',
  'totaldestinations',
]);

const SAFE_DESTINATION_FIELDS = new Set([
  'destinationid',
  'destination',
  'bucketid',
  'name',
  'displayname',
  'description',
  'type',
  'destinationtype',
  'provider',
]);

/** Safe Organization fields only — never PSAConfigs, Email, Webhooks, RemoteStorage. */
const SAFE_ORGANIZATION_FIELDS = new Set([
  'organizationid',
  'id',
  'name',
  'displayname',
  'hosts',
  'issuspended',
  'usercount',
  'devicecount',
  'totalusers',
  'totaldevices',
  'destinationcount',
  'totaldestinations',
]);

/**
 * Safe BucketProperties fields only — never ReadWriteKey or unknown secret-bearing
 * fields. SizeMeasurement is projected separately (non-secret counters only).
 */
const SAFE_BUCKET_FIELDS = new Set([
  'bucketid',
  'id',
  'organizationid',
  'createtime',
  'readwritekeyformat',
]);

const SAFE_SIZE_MEASUREMENT_FIELDS = new Set([
  'size',
  'measurestarted',
  'measurecompleted',
]);

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[_-\s]/g, '');
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Prototype-free dict so keys like "__proto__" become own properties. */
function emptyDict(): Record<string, unknown> {
  return Object.create(null) as Record<string, unknown>;
}

function isPrimitive(value: unknown): value is string | number | boolean | null {
  return value === null || typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean';
}

/** Allow-listed scalars (and arrays of scalars). Objects are dropped. */
function projectPrimitiveValue(value: unknown): unknown {
  if (isPrimitive(value)) return value;
  if (Array.isArray(value)) return value.filter(isPrimitive);
  return undefined;
}

function projectPolicy(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) =>
      isObject(entry) ? projectPolicy(entry) : isPrimitive(entry) ? { PolicyName: entry } : {},
    );
  }
  if (!isObject(value)) return emptyDict();
  const out = emptyDict();
  for (const [key, fieldValue] of Object.entries(value)) {
    const normalized = normalizeKey(key);
    if ((normalized === 'policyname' || normalized === 'groupname') && isPrimitive(fieldValue)) {
      out[key] = fieldValue;
    }
  }
  return out;
}

function projectDestination(value: unknown): Record<string, unknown> {
  if (!isObject(value)) return emptyDict();
  const out = emptyDict();
  for (const [key, fieldValue] of Object.entries(value)) {
    if (!SAFE_DESTINATION_FIELDS.has(normalizeKey(key))) continue;
    const projected = projectPrimitiveValue(fieldValue);
    if (projected !== undefined) out[key] = projected;
  }
  return out;
}

/**
 * Comet Destinations is a dictionary keyed by GUID (DestinationConfig values).
 * Arrays are accepted for defensive compatibility.
 */
function projectDestinations(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((entry) => projectDestination(entry));
  if (!isObject(value)) return emptyDict();
  const out = emptyDict();
  for (const [key, entry] of Object.entries(value)) {
    if (isObject(entry)) out[key] = projectDestination(entry);
  }
  return out;
}

function projectUserProfile(value: unknown): Record<string, unknown> {
  if (!isObject(value)) return emptyDict();
  const out = emptyDict();
  for (const [key, fieldValue] of Object.entries(value)) {
    const normalized = normalizeKey(key);
    if (normalized === 'user' || normalized === 'targetuser') {
      out[key] = projectUserProfile(fieldValue);
    } else if (normalized === 'destinations' || normalized === 'destination') {
      out[key] = projectDestinations(fieldValue);
    } else if (
      normalized === 'policies' ||
      normalized === 'groups' ||
      normalized === 'policynames' ||
      normalized === 'groupnames'
    ) {
      out[key] = projectPolicy(fieldValue);
    } else if (SAFE_USER_FIELDS.has(normalized)) {
      const projected = projectPrimitiveValue(fieldValue);
      if (projected !== undefined) out[key] = projected;
    }
  }
  return out;
}

function projectOrganization(value: unknown): Record<string, unknown> {
  if (!isObject(value)) return emptyDict();
  const out = emptyDict();
  for (const [key, fieldValue] of Object.entries(value)) {
    const normalized = normalizeKey(key);
    if (!SAFE_ORGANIZATION_FIELDS.has(normalized)) continue;
    const projected = projectPrimitiveValue(fieldValue);
    if (projected !== undefined) out[key] = projected;
  }
  return out;
}

function projectSizeMeasurement(value: unknown): Record<string, unknown> {
  if (!isObject(value)) return emptyDict();
  const out = emptyDict();
  for (const [key, fieldValue] of Object.entries(value)) {
    if (!SAFE_SIZE_MEASUREMENT_FIELDS.has(normalizeKey(key))) continue;
    const projected = projectPrimitiveValue(fieldValue);
    if (projected !== undefined) out[key] = projected;
  }
  return out;
}

function projectBucket(value: unknown): Record<string, unknown> {
  if (!isObject(value)) return emptyDict();
  const out = emptyDict();
  for (const [key, fieldValue] of Object.entries(value)) {
    const normalized = normalizeKey(key);
    if (normalized === 'size') {
      out[key] = projectSizeMeasurement(fieldValue);
      continue;
    }
    if (!SAFE_BUCKET_FIELDS.has(normalized)) continue;
    const projected = projectPrimitiveValue(fieldValue);
    if (projected !== undefined) out[key] = projected;
  }
  return out;
}

/**
 * Comet may return CometAPIResponseMessage on HTTP 2xx. Detect that before
 * allow-list projection drops Status/Message and turns the failure into `{}`.
 * Field names are matched case-insensitively; Status must be a finite number >= 400
 * and Message must be present (shape gate only — Message text is never echoed).
 */
function assertNotCometErrorEnvelope(value: unknown): void {
  if (!isObject(value)) return;
  let status: number | undefined;
  let hasMessage = false;
  for (const [key, fieldValue] of Object.entries(value)) {
    const normalized = normalizeKey(key);
    if (normalized === 'status' && typeof fieldValue === 'number' && Number.isFinite(fieldValue)) {
      status = fieldValue;
    } else if (normalized === 'message' && typeof fieldValue === 'string') {
      hasMessage = true;
    }
  }
  if (status !== undefined && status >= 400 && hasMessage) {
    // Status only — vendor Message may contain storage credentials (CWE-209).
    throw new CometApiError(`Comet API error (Status ${status}).`, status);
  }
}

/** storage/bucket-properties → always a single BucketProperties object. */
function projectBucketProperties(value: unknown): Record<string, unknown> {
  assertNotCometErrorEnvelope(value);
  return projectBucket(value);
}

/**
 * storage/list-buckets → Dictionary<string, BucketProperties> (or wrapper/array).
 * Project every bucket; drop unlisted / secret-bearing fields by default.
 */
function projectBuckets(value: unknown): unknown {
  assertNotCometErrorEnvelope(value);
  if (Array.isArray(value)) return value.map((entry) => projectBucket(entry));
  if (!isObject(value)) return emptyDict();

  const bucketsKey = Object.keys(value).find((key) => {
    const n = normalizeKey(key);
    return n === 'buckets' || n === 'storagebuckets';
  });
  if (bucketsKey !== undefined) {
    const wrapped = emptyDict();
    wrapped[bucketsKey] = projectBuckets(value[bucketsKey]);
    return wrapped;
  }

  const entries = Object.entries(value);
  if (entries.length > 0 && entries.every(([, entry]) => isObject(entry))) {
    const out = emptyDict();
    for (const [key, entry] of entries) {
      out[key] = projectBucket(entry);
    }
    return out;
  }

  return projectBucket(value);
}

/**
 * organization/list may return a GUID-keyed dictionary, an array, or a wrapper
 * object with an Organizations field. Project every Organization; drop the rest.
 */
function projectOrganizations(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((entry) => projectOrganization(entry));
  if (!isObject(value)) return {};

  const orgKey = Object.keys(value).find((key) => normalizeKey(key) === 'organizations');
  if (orgKey !== undefined) {
    const wrapped = emptyDict();
    wrapped[orgKey] = projectOrganizations(value[orgKey]);
    return wrapped;
  }

  const entries = Object.entries(value);
  if (entries.length > 0 && entries.every(([, entry]) => isObject(entry))) {
    const out = emptyDict();
    for (const [key, entry] of entries) {
      out[key] = projectOrganization(entry);
    }
    return out;
  }

  return projectOrganization(value);
}

/** Top-level GroupPolicy metadata only — never nested UserPolicy. */
const SAFE_GROUP_POLICY_FIELDS = new Set([
  'policyid',
  'id',
  'name',
  'policyname',
  'description',
  'organizationid',
  'isdefault',
  'default',
  'defaultpolicy',
  'createdat',
  'updatedat',
  'modifiedat',
]);

function projectGroupPolicy(value: unknown): Record<string, unknown> {
  if (!isObject(value)) return emptyDict();
  const out = emptyDict();
  for (const [key, fieldValue] of Object.entries(value)) {
    const normalized = normalizeKey(key);
    if (!SAFE_GROUP_POLICY_FIELDS.has(normalized)) continue;
    const projected = projectPrimitiveValue(fieldValue);
    if (projected !== undefined) out[key] = projected;
  }
  return out;
}

function projectGroupPolicies(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.flatMap((entry): unknown[] => {
      if (typeof entry === 'string') return [entry];
      if (isObject(entry)) return [projectGroupPolicy(entry)];
      return [];
    });
  }
  if (!isObject(value)) return emptyDict();

  const policiesKey = Object.keys(value).find((key) => {
    const n = normalizeKey(key);
    return n === 'policies' || n === 'grouppolicies';
  });
  if (policiesKey !== undefined) {
    const wrapped = emptyDict();
    wrapped[policiesKey] = projectGroupPolicies(value[policiesKey]);
    return wrapped;
  }

  // /policies/list → Dictionary<string, string> (id → name).
  // /policies/list-full → Dictionary<string, GroupPolicy> (id → object).
  const out = emptyDict();
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry === 'string') out[key] = entry;
    else if (isObject(entry)) out[key] = projectGroupPolicy(entry);
    // Drop non-string, non-object values.
  }
  return out;
}

/** Tiers from TypeSafe Jev (jev-latest), 2026-12-16 — see tool-tiers.json. */
function textTool(
  name: string,
  tier: ToolTier,
  description: string,
  properties: ToolDef['tool']['inputSchema']['properties'],
  required: string[],
  handler: ToolDef['handler'],
): ToolDef {
  return {
    tier,
    tool: {
      name,
      description,
      inputSchema: {
        type: 'object',
        properties: properties ?? {},
        ...(required.length ? { required } : {}),
        additionalProperties: false,
      },
      // All v1 tools are non-mutating REST reads; Conduit access uses `tier`.
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    },
    handler,
  };
}

export const CATALOG_TOOLS: readonly ToolDef[] = [
  textTool(
    'comet_backup_server_info',
    'read',
    'Get Comet Management Console version/meta information (admin/meta/version).',
    {},
    [],
    async (_args, creds) => cometPost(creds, { path: '/api/v1/admin/meta/version' }),
  ),

  textTool(
    'comet_backup_server_stats',
    'read',
    'Get Comet Management Console server statistics (admin/meta/stats).',
    {
      Simple: { type: 'boolean', description: 'Return the requested Comet statistics format.' },
    },
    ['Simple'],
    async (args, creds) =>
      cometPost(creds, {
        path: '/api/v1/admin/meta/stats',
        fields: { Simple: requireBoolean(args, 'Simple') },
      }),
  ),

  textTool(
    'comet_backup_list_users',
    'admin',
    'List Comet Backup user account names on this Management Console (admin/list-users).',
    {},
    [],
    async (_args, creds) => cometPost(creds, { path: '/api/v1/admin/list-users' }),
  ),

  textTool(
    'comet_backup_get_user',
    'admin',
    'Get a Comet Backup user profile with allow-listed destination metadata (admin/get-user-profile). Storage vault credentials are never returned.',
    {
      username: { type: 'string', description: 'Target Comet username (TargetUser).' },
    },
    ['username'],
    async (args, creds) =>
      projectUserProfile(
        await cometPost(creds, {
          path: '/api/v1/admin/get-user-profile',
          fields: { TargetUser: requireString(args, 'username') },
        }),
      ),
  ),

  textTool(
    'comet_backup_list_live_devices',
    'read',
    'List live/connected Comet Backup devices via the dispatcher (admin/dispatcher/list-active).',
    {},
    [],
    async (_args, creds) => cometPost(creds, { path: '/api/v1/admin/dispatcher/list-active' }),
  ),

  textTool(
    'comet_backup_list_recent_jobs',
    'read',
    'List recent backup/restore jobs across the Management Console (admin/get-jobs-recent).',
    {},
    [],
    async (_args, creds) => cometPost(creds, { path: '/api/v1/admin/get-jobs-recent' }),
  ),

  textTool(
    'comet_backup_list_user_jobs',
    'read',
    'List jobs for a specific Comet user (admin/get-jobs-for-user).',
    {
      username: { type: 'string', description: 'Target Comet username (TargetUser).' },
    },
    ['username'],
    async (args, creds) =>
      cometPost(creds, {
        path: '/api/v1/admin/get-jobs-for-user',
        fields: { TargetUser: requireString(args, 'username') },
      }),
  ),

  textTool(
    'comet_backup_list_jobs_for_date_range',
    'read',
    'List jobs in a Unix-epoch date range (admin/get-jobs-for-date-range). Start/End are seconds since epoch.',
    {
      start: { type: 'number', description: 'Range start as Unix epoch seconds.' },
      end: { type: 'number', description: 'Range end as Unix epoch seconds.' },
    },
    ['start', 'end'],
    async (args, creds) => {
      const start = optionalNumber(args, 'start');
      const end = optionalNumber(args, 'end');
      if (start === undefined || end === undefined) {
        throw new ArgumentError('start and end are required Unix epoch seconds.');
      }
      return cometPost(creds, {
        path: '/api/v1/admin/get-jobs-for-date-range',
        fields: { Start: Math.trunc(start), End: Math.trunc(end) },
      });
    },
  ),

  textTool(
    'comet_backup_get_job',
    'read',
    'Get properties for a single job by GUID (admin/get-job-properties).',
    {
      jobId: { type: 'string', description: 'Job GUID (JobID).' },
    },
    ['jobId'],
    async (args, creds) =>
      cometPost(creds, {
        path: '/api/v1/admin/get-job-properties',
        fields: { JobID: requireString(args, 'jobId') },
      }),
  ),

  textTool(
    'comet_backup_get_job_log',
    'admin',
    'Get a job log by GUID (admin/get-job-log). Large logs are truncated by this server.',
    {
      jobId: { type: 'string', description: 'Job GUID (JobID).' },
    },
    ['jobId'],
    async (args, creds) => {
      const raw = await cometPost(creds, {
        path: '/api/v1/admin/get-job-log',
        fields: { JobID: requireString(args, 'jobId') },
        responseMode: 'text',
      });
      if (typeof raw === 'string' && raw.length > maxJobLogChars()) {
        return {
          truncated: true,
          maxChars: maxJobLogChars(),
          log: raw.slice(0, maxJobLogChars()),
        };
      }
      return raw;
    },
  ),

  textTool(
    'comet_backup_list_storage_buckets',
    'read',
    'List storage buckets on the Management Console (admin/storage/list-buckets). Returns allow-listed BucketProperties metadata only; ReadWriteKey and unknown fields are never returned.',
    {},
    [],
    async (_args, creds) =>
      projectBuckets(await cometPost(creds, { path: '/api/v1/admin/storage/list-buckets' })),
  ),

  textTool(
    'comet_backup_get_storage_bucket',
    'read',
    'Get properties for a storage bucket (admin/storage/bucket-properties). Returns allow-listed BucketProperties metadata only; ReadWriteKey and unknown fields are never returned.',
    {
      bucketId: { type: 'string', description: 'Storage bucket identifier (BucketID).' },
    },
    ['bucketId'],
    async (args, creds) =>
      projectBucketProperties(
        await cometPost(creds, {
          path: '/api/v1/admin/storage/bucket-properties',
          fields: { BucketID: requireString(args, 'bucketId') },
        }),
      ),
  ),

  textTool(
    'comet_backup_list_policies',
    'read',
    'List policies configured on the Management Console (admin/policies/list). Projects the id→name map as strings, or allow-listed GroupPolicy metadata when objects are returned; nested Policy/UserPolicy is never returned.',
    {},
    [],
    async (_args, creds) =>
      projectGroupPolicies(await cometPost(creds, { path: '/api/v1/admin/policies/list' })),
  ),

  textTool(
    'comet_backup_list_organizations',
    'admin',
    'List organizations (MSP multi-tenant) on the Management Console (admin/organization/list). Requires Auth Role / multi-tenant support. Projects allow-listed Organization metadata only.',
    {
      organizationId: {
        type: 'string',
        description: 'Optional organization filter if the Console expects one.',
      },
    },
    [],
    async (args, creds) => {
      const organizationId = optionalString(args, 'organizationId');
      return projectOrganizations(
        await cometPost(creds, {
          path: '/api/v1/admin/organization/list',
          fields: organizationId ? { OrganizationID: organizationId } : {},
        }),
      );
    },
  ),
];

export const TOOL_NAMES = CATALOG_TOOLS.map((d) => d.tool.name);
