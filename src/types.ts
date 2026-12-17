/** Per-request Comet Management Console credentials (gateway headers or env). */
export interface CometCredentials {
  serverUrl: string;
  username: string;
  apiToken: string;
}

/** Caller-supplied arguments failed validation. Never reaches Comet. */
export class ArgumentError extends Error {}

/** Credentials are missing or malformed. Messages never contain secrets. */
export class CredentialError extends Error {}

/** SSRF / URL safety rejection. Messages never include credentials. */
export class SsrfError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
  }
}

/** Any non-2xx, redirect, oversized, malformed, or unreachable upstream response. */
export class CometApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}
