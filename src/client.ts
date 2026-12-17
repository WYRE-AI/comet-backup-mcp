/**
 * Comet Management Console REST client.
 *
 * Auth: form-urlencoded POST with Username + AuthType=Token + Password=apiToken
 * (admin personal API token). Docs: https://docs.cometbackup.com/latest/api/api-guide/
 *
 * serverUrl is customer-controlled: every call validates + IP-pins the origin
 * (unitrends / WYREAI-301 pattern) and refuses redirects.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import {
  API_TOKEN_ENV,
  isGatewayMode,
  maxUpstreamBytes,
  requestTimeoutMs,
  SERVER_URL_ENV,
  USERNAME_ENV,
} from './config.js';
import { renderSafe } from './redact.js';
import {
  describeConnectFailure,
  rejectIfRedirect,
  validateAndPinVendorUrl,
  type PinnableRequestInit,
} from './ssrf.js';
import {
  ArgumentError,
  CometApiError,
  CredentialError,
  SsrfError,
  type CometCredentials,
} from './types.js';
import { VERSION } from './version.js';

const credentialStore = new AsyncLocalStorage<CometCredentials>();
const callerSignal = new AsyncLocalStorage<AbortSignal>();

/** Runs a credential-scoped operation and restores the prior credential context. */
export function runWithCredentials<T>(creds: CometCredentials, fn: () => T): T {
  return credentialStore.run(creds, fn);
}

/** Secrets in scope for log redaction (never logged themselves). */
export function scopedSecrets(): string[] {
  const c = credentialStore.getStore();
  if (c) {
    return [c.apiToken, c.username].filter((s) => typeof s === 'string' && s.length > 0);
  }
  if (isGatewayMode()) return [];
  const serverUrl = process.env[SERVER_URL_ENV]?.trim();
  const username = process.env[USERNAME_ENV]?.trim();
  const apiToken = process.env[API_TOKEN_ENV]?.trim();
  if (!serverUrl || !username || !apiToken) return [];
  return [apiToken, username];
}

/** Returns credential values redaction must cover for the active context. */
export function runWithAbortSignal<T>(signal: AbortSignal | undefined, fn: () => T): T {
  return signal ? callerSignal.run(signal, fn) : fn();
}

function requestSignal(): AbortSignal {
  const timeout = AbortSignal.timeout(requestTimeoutMs());
  const caller = callerSignal.getStore();
  return caller ? AbortSignal.any([timeout, caller]) : timeout;
}

/** Resolves credentials from the request context or local environment. */
export function resolveCredentials(): CometCredentials {
  const scoped = credentialStore.getStore();
  if (scoped) return scoped;
  if (isGatewayMode()) {
    throw new CredentialError(
      'No Comet credentials on this request. Gateway mode requires X-Comet-Server-URL, X-Comet-Username, and X-Comet-Api-Token headers.',
    );
  }
  const serverUrl = process.env[SERVER_URL_ENV]?.trim();
  const username = process.env[USERNAME_ENV]?.trim();
  const apiToken = process.env[API_TOKEN_ENV]?.trim();
  if (!serverUrl || !username || !apiToken) {
    throw new CredentialError(
      `Missing Comet credentials. Set ${SERVER_URL_ENV}, ${USERNAME_ENV}, and ${API_TOKEN_ENV}.`,
    );
  }
  return { serverUrl, username, apiToken };
}

/** Validates credential shapes without changing credential values. */
export function validateCredentialShapes(creds: CometCredentials): CometCredentials {
  const serverUrl = creds.serverUrl?.trim();
  const username = creds.username?.trim();
  const apiToken = creds.apiToken?.trim();
  if (!serverUrl) throw new CredentialError('Comet serverUrl is required.');
  if (!username) throw new CredentialError('Comet username is required.');
  if (!apiToken) throw new CredentialError('Comet apiToken is required.');
  if (username.length > 256) throw new CredentialError('Comet username is too long.');
  if (apiToken.length > 4096) throw new CredentialError('Comet apiToken is too long.');
  return { serverUrl, username, apiToken };
}

function apiPath(path: string): string {
  const cleaned = path.startsWith('/') ? path : `/${path}`;
  if (!cleaned.startsWith('/api/v1/')) {
    throw new ArgumentError('Refusing to call a path outside /api/v1/.');
  }
  if (cleaned.includes('..') || cleaned.includes('\\')) {
    throw new ArgumentError('Refusing path traversal.');
  }
  return cleaned;
}

/** Management Console request payload, including response mode and extra fields. */
export interface CometRequest {
  /** Path under the Management Console, e.g. /api/v1/admin/list-users */
  path: string;
  /** Extra form fields (never Username/AuthType/Password — those come from credentials). */
  fields?: Record<string, string | number | boolean | undefined>;
  /** Response body interpretation; Comet job logs use text/plain. */
  responseMode?: 'json' | 'text';
}

/**
 * POST form-urlencoded to the pinned Comet Management Console.
 * Always AuthType=Token; token is sent as Password (and Token) per Comet docs.
 */
export async function cometPost(creds: CometCredentials, req: CometRequest): Promise<unknown> {
  const validated = validateCredentialShapes(creds);
  const path = apiPath(req.path);
  const pinned = await validateAndPinVendorUrl(validated.serverUrl);
  const url = new URL(path, `${pinned.origin}/`);

  const body = new URLSearchParams();
  body.set('Username', validated.username);
  body.set('AuthType', 'Token');
  body.set('Password', validated.apiToken);
  body.set('Token', validated.apiToken);
  for (const [key, value] of Object.entries(req.fields ?? {})) {
    if (value === undefined) continue;
    if (key === 'Username' || key === 'AuthType' || key === 'Password' || key === 'Token') {
      throw new ArgumentError(`Refusing to override auth field ${key}.`);
    }
    body.set(key, String(value));
  }

  const signal = requestSignal();
  const init: PinnableRequestInit = {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
      'user-agent': `comet-backup-mcp/${VERSION}`,
    },
    body: body.toString(),
    redirect: 'manual',
    signal,
    dispatcher: pinned.dispatcher,
  };

  let res: Response;
  try {
    res = await fetch(url, init);
    if (res.status >= 300 && res.status < 400) {
      // Cancel any redirect body before throwing so close() is not held open.
      await res.body?.cancel().catch(() => undefined);
      rejectIfRedirect(res, 'Comet server');
    }
    const responseMode = req.responseMode ?? 'json';
    const credentialSecrets = [validated.username, validated.apiToken].filter(
      (secret) => typeof secret === 'string' && secret.length > 0,
    );
    return await readResult(res, path, responseMode, credentialSecrets);
  } catch (err) {
    if (err instanceof CometApiError) throw err;
    const aborted = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    if (aborted) throw new CometApiError('The Comet API request timed out or was cancelled.');
    if (err instanceof SsrfError) throw err;
    const { message, cause } = describeConnectFailure(err);
    throw new CometApiError(`${message} (${cause})`);
  } finally {
    // Body must already be fully consumed by readResult above. Prefer close()
    // so in-flight work drains; fall back to destroy if close is unavailable.
    try {
      const agent = pinned.dispatcher as { close?: () => Promise<void>; destroy?: () => Promise<void> };
      if (typeof agent.close === 'function') await agent.close();
      else if (typeof agent.destroy === 'function') await agent.destroy();
    } catch {
      // ignore teardown failures; never replace the primary vendor error
    }
  }
}

async function readResult(
  res: Response,
  path: string,
  responseMode: 'json' | 'text',
  credentialSecrets: readonly string[],
): Promise<unknown> {
  if (!res.ok) throw await vendorError(res, path, credentialSecrets);

  const text = await readBoundedText(res, maxUpstreamBytes());
  if (!text) return null;
  if (responseMode === 'text') return text;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new CometApiError(`Comet API returned a non-JSON body for POST ${path}.`, res.status);
  }
}

async function vendorError(
  res: Response,
  path: string,
  credentialSecrets: readonly string[],
): Promise<CometApiError> {
  const body = await readBoundedText(res, 64 * 1024).catch(() => '');
  let message: string | undefined;
  try {
    const parsed = JSON.parse(body) as { Message?: unknown; message?: unknown; Status?: unknown; status?: unknown };
    if (typeof parsed.Message === 'string') message = parsed.Message;
    else if (typeof parsed.message === 'string') message = parsed.message;
  } catch {
    const trimmed = body.trim();
    message = trimmed && !trimmed.startsWith('<') ? trimmed.slice(0, 500) : undefined;
  }

  const status = res.status;
  const hint =
    status === 401 || status === 403
      ? ': check username and API token (AuthType=Token); Auth Role must be enabled'
      : status === 404
        ? ': endpoint not found on this Management Console'
        : status === 429
          ? ': rate limited'
          : '';
  const safeMsg = message ? renderSafe(message, 500, credentialSecrets) : undefined;
  return new CometApiError(
    [`Comet API error (HTTP ${status}) on POST ${path}${hint}.`, safeMsg].filter(Boolean).join(' '),
    status,
  );
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const tooLarge = () => new CometApiError(`Comet API response exceeded ${maxBytes} bytes.`);
  const declared = Number.parseInt(res.headers.get('content-length') ?? '', 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    let chunk: ReadableStreamReadResult<Uint8Array>;
    try {
      chunk = await reader.read();
    } catch (err) {
      const aborted = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      throw aborted
        ? new CometApiError('The Comet API request timed out or was cancelled.')
        : new CometApiError('The Comet API connection failed while reading the response.', res.status);
    }
    const { done, value } = chunk;
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
