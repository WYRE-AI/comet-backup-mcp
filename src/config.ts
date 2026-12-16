/**
 * Tool tiers match Jev (jev-latest) ratings in tool-tiers.json.
 * Conduit's X-Conduit-Tool-Tiers header can only narrow this set.
 */
export type ToolTier = 'read' | 'admin';

/** All tool tiers supported by this server. */
export const ALL_TIERS: readonly ToolTier[] = ['read', 'admin'];

/** Tool tiers enabled when COMET_TOOL_TIERS is unset or blank. */
export const DEFAULT_TIERS: readonly ToolTier[] = ['read', 'admin'];

/** Environment variables for stdio and AUTH_MODE=env. Never read in gateway mode. */
export const SERVER_URL_ENV = 'COMET_SERVER_URL';
/** Environment variable carrying the Comet Management Console username. */
export const USERNAME_ENV = 'COMET_USERNAME';
/** Environment variable carrying the Comet Management Console API token. */
export const API_TOKEN_ENV = 'COMET_API_TOKEN';

/** Environment variable naming the enabled tool tiers. */
export const TOOL_TIERS_ENV = 'COMET_TOOL_TIERS';

/** Request header carrying Conduit's per-request tier narrow (Node lowercases). */
export const TOOL_TIERS_HEADER = 'x-conduit-tool-tiers';

/**
 * Parses COMET_TOOL_TIERS. Unset or blank means DEFAULT_TIERS. An unknown
 * value throws so a typo fails loudly at startup.
 */
export function parseToolTiers(raw: string | undefined): ReadonlySet<ToolTier> {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return new Set(DEFAULT_TIERS);
  const tiers = new Set<ToolTier>();
  for (const part of trimmed.split(',')) {
    const value = part.trim().toLowerCase();
    if (!value) continue;
    if (!(ALL_TIERS as readonly string[]).includes(value)) {
      throw new Error(`Invalid ${TOOL_TIERS_ENV} entry "${value}". Allowed: ${ALL_TIERS.join(', ')}.`);
    }
    tiers.add(value as ToolTier);
  }
  if (tiers.size === 0) return new Set(DEFAULT_TIERS);
  return tiers;
}

/**
 * Narrows configured tiers by an optional header value. Absent header = no
 * change. Empty header = no tools. Unknown tokens are ignored (fail closed
 * by omission, never widen).
 */
export function narrowTiers(
  configured: ReadonlySet<ToolTier>,
  header: string | undefined,
): ReadonlySet<ToolTier> {
  if (header === undefined) return configured;
  const requested = new Set<ToolTier>();
  for (const part of header.split(',')) {
    const value = part.trim().toLowerCase();
    if ((ALL_TIERS as readonly string[]).includes(value) && configured.has(value as ToolTier)) {
      requested.add(value as ToolTier);
    }
  }
  return requested;
}

function positiveInt(raw: string | undefined, fallback: number, max: number, min = 1): number {
  const n = Number.parseInt((raw ?? '').trim(), 10);
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.min(n, max);
}

/** Maximum accepted Management Console request body size. */
export const MAX_BODY_BYTES = 1024 * 1024;

/** Management Console request timeout in milliseconds. */
export function requestTimeoutMs(): number {
  return positiveInt(process.env.COMET_REQUEST_TIMEOUT_MS, 30_000, 120_000);
}

/** Maximum characters retained in successful tool responses. */
export function maxResponseChars(): number {
  return positiveInt(process.env.COMET_MAX_RESPONSE_CHARS, 60_000, 1_000_000);
}

/** Maximum bytes retained in successful Management Console responses. */
export function maxUpstreamBytes(): number {
  return positiveInt(process.env.COMET_MAX_UPSTREAM_BYTES, 4 * 1024 * 1024, 128 * 1024 * 1024);
}

/** Job log responses can be large; cap more aggressively by default. */
/** Maximum characters retained in Management Console job logs. */
export function maxJobLogChars(): number {
  return positiveInt(process.env.COMET_MAX_JOB_LOG_CHARS, 32_000, 500_000);
}

/** Authentication mode: gateway credentials or local environment credentials. */
export type AuthMode = 'gateway' | 'env';

export function parseAuthMode(raw: string | undefined): AuthMode {
  const value = (raw ?? '').trim().toLowerCase() || 'env';
  if (value !== 'gateway' && value !== 'env') {
    throw new Error(`AUTH_MODE must be "gateway" or "env" (got "${(raw ?? '').trim()}").`);
  }
  return value;
}

let gatewayLocked = false;

export function lockGatewayMode(): void {
  gatewayLocked = true;
}

/** Test-only. */
export function resetGatewayLock(): void {
  gatewayLocked = false;
}

export function isGatewayMode(): boolean {
  return gatewayLocked || parseAuthMode(process.env.AUTH_MODE) === 'gateway';
}
