/**
 * SSRF guards for customer-supplied Comet Management Console URLs.
 *
 * Ported from Conduit's unitrends validate path (src/credentials/safe-fetch.ts
 * + pinOrRejectBaseUrl / rejectIfRedirect in vendor-config.ts):
 *   - HTTPS only
 *   - hostname must resolve; every address must be public (no loopback,
 *     RFC1918, link-local, CGNAT, IMDS, reserved, non-global IPv6)
 *   - dial-time IP pin via undici Agent so DNS rebinding cannot redirect
 *   - redirect: "manual" + reject every 3xx (callers must check)
 *
 * Applied before every outbound Comet call.
 */
import { promises as dns, lookup as dnsLookup } from 'node:dns';
import net from 'node:net';
import { Agent, buildConnector, type Dispatcher } from 'undici';
import { SsrfError } from './types.js';

/** Internal error code returned when a dialed peer is not publicly reachable. */
export const PEER_NON_PUBLIC = 'peer_non_public';
/** Message used when connection to the Comet Management Console fails. */
export const CONNECT_FAILED_MESSAGE = 'Could not connect.';

/** Request initialization with an optional pinned undici dispatcher. */
export type PinnableRequestInit = RequestInit & { dispatcher?: Dispatcher };

/** Public origin and pinned dial target for a Comet Management Console URL. */
export interface PinnedDialTarget {
  addresses: string[];
  origin: string;
  dispatcher: Dispatcher;
}

/** Validates and resolves a customer-supplied HTTPS origin without exposing it in errors. */
async function resolveAndValidate(input: string): Promise<{ origin: string; hostname: string; addrs: string[] }> {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new SsrfError('Invalid URL.');
  }

  if (url.protocol !== 'https:') {
    throw new SsrfError('URL must use https.');
  }
  if (url.username || url.password) {
    throw new SsrfError('URL must not include credentials.');
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  if (!hostname) throw new SsrfError('URL is missing a hostname.');

  if (net.isIP(hostname)) {
    if (!isPublicIp(hostname)) {
      throw new SsrfError('URL points to a non-public IP.');
    }
    return { origin: url.origin, hostname, addrs: [hostname] };
  }

  const [v4Result, v6Result] = await Promise.allSettled([dns.resolve4(hostname), dns.resolve6(hostname)]);
  const addrs = [
    ...(v4Result.status === 'fulfilled' ? v4Result.value : []),
    ...(v6Result.status === 'fulfilled' ? v6Result.value : []),
  ];

  if (addrs.length === 0) {
    const causes = [v4Result, v6Result]
      .filter((r): r is PromiseRejectedResult => r.status === 'rejected')
      .map((r) => r.reason);
    const cause = causes.find((r) => (r as { code?: unknown } | null)?.code === 'EAI_AGAIN') ?? causes[0];
    throw new SsrfError('Hostname did not resolve.', { cause });
  }

  for (const ip of addrs) {
    if (!isPublicIp(ip)) {
      throw new SsrfError('Hostname resolves to a non-public IP.');
    }
  }

  return { origin: url.origin, hostname, addrs };
}

/** Validate a customer server URL and return its normalized public HTTPS origin. */
export async function validateVendorBaseUrl(input: string): Promise<string> {
  const { origin } = await resolveAndValidate(input.trim());
  return origin;
}

/** Validate, resolve, and pin a customer server URL to a public-only undici dispatcher. */
export async function validateAndPinVendorUrl(input: string): Promise<PinnedDialTarget> {
  const { origin, addrs } = await resolveAndValidate(input.trim());
  return {
    addresses: addrs,
    origin,
    dispatcher: createPublicOnlyAgent({ lookup: buildPinnedLookup(addrs) }),
  };
}

/** Resolved address family and address used for pinning. */
export interface PinnedLookupAddress {
  address: string;
  family: number;
}

/** Callback used to resolve a pinned address family for a hostname. */
export type PinnedLookupFunction = (
  hostname: string,
  options: { family?: number | 'IPv4' | 'IPv6'; all?: boolean; hints?: number } | undefined,
  callback: (err: Error | null, address: string | PinnedLookupAddress[], family?: number) => void,
) => void;

/** Build a pinned DNS lookup function for the supplied addresses. */
export function buildPinnedLookup(addrs: string[]): PinnedLookupFunction {
  return (_hostname, options, callback) => {
    const wantFamily = normalizeFamily(options?.family);
    const familyMatches = wantFamily ? addrs.filter((ip) => net.isIP(ip) === wantFamily) : addrs;
    const candidates = familyMatches.length > 0 ? familyMatches : addrs;
    if (candidates.length === 0) {
      callback(new Error('No pinned address available for the requested IP family.'), '', 0);
      return;
    }
    if (options?.all) {
      callback(
        null,
        candidates.map((address) => ({ address, family: net.isIP(address) })),
      );
      return;
    }
    const address = candidates[0];
    callback(null, address, net.isIP(address));
  };
}

function normalizeFamily(family: number | 'IPv4' | 'IPv6' | undefined): number {
  if (family === 'IPv4') return 4;
  if (family === 'IPv6') return 6;
  return family ?? 0;
}

/** Return whether an IP address is publicly reachable. */
export function isPublicIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) return isPublicIpv4(ip);
  if (family === 6) {
    const hextets = parseIpv6(ip);
    return hextets !== null && isPublicIpv6(hextets);
  }
  return false;
}

/** Reject an unexpected redirect response without following it. */
export function rejectIfRedirect(res: Response, label = 'Comet server'): void {
  if (res.status >= 300 && res.status < 400) {
    throw new SsrfError(`${label} returned an unexpected redirect (HTTP ${res.status}) — refusing to follow it.`);
  }
}

/** Describe a connection failure while omitting sensitive transport details. */
export function describeConnectFailure(err: unknown): { message: string; cause: string } {
  const code =
    err instanceof Error && err.cause instanceof Error
      ? (err.cause as Error & { code?: unknown }).code
      : err instanceof Error
        ? (err as Error & { code?: unknown }).code
        : undefined;
  const cause = typeof code === 'string' && /^[A-Za-z0-9_]{1,40}$/.test(code) ? code : 'unknown';
  return { message: CONNECT_FAILED_MESSAGE, cause };
}

/** Create a connector that permits only public Comet addresses. */
export function publicOnlyConnector(
  options: buildConnector.BuildOptions = {},
  isAllowed: (ip: string) => boolean = isPublicIp,
): buildConnector.connector {
  const lookup = checkedLookup(((options as { lookup?: LookupFn }).lookup ?? dnsLookup) as LookupFn, isAllowed);
  const connect = buildConnector({ ...options, lookup } as buildConnector.BuildOptions);
  return (opts, callback) => {
    connect(opts, (err, socket) => {
      if (err) {
        callback(err, null);
        return;
      }
      const remote = socket.remoteAddress;
      if (!remote || !isAllowed(remote)) {
        socket.destroy();
        callback(peerNonPublicError(), null);
        return;
      }
      callback(null, socket);
    });
  };
}

function peerNonPublicError(): Error {
  return Object.assign(new Error('Connection to a non-public IP refused.'), { code: PEER_NON_PUBLIC });
}

type LookupFn = (hostname: string, options: unknown, callback: (...args: unknown[]) => void) => void;

function checkedLookup(lookup: LookupFn, isAllowed: (ip: string) => boolean): LookupFn {
  return (hostname, options, callback) => {
    lookup(hostname, options, (err, address, family) => {
      if (err) {
        callback(err, address, family);
        return;
      }
      const answers = Array.isArray(address)
        ? (address as Array<{ address: string }>).map((a) => a.address)
        : [address as string];
      if (!answers.every(isAllowed)) {
        callback(peerNonPublicError(), undefined, undefined);
        return;
      }
      callback(null, address, family);
    });
  };
}

/** Create a public-only undici agent for pinned Comet connections. */
export function createPublicOnlyAgent(connectOptions: buildConnector.BuildOptions = {}): Agent {
  return new Agent({ connect: publicOnlyConnector(connectOptions) });
}

function isPublicIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b, c] = parts;
  if (a === 0) return false;
  if (a === 10) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && c === 0) return false;
  if (a === 192 && b === 0 && c === 2) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a >= 224 && a <= 239) return false;
  if (a >= 240) return false;
  return true;
}

function parseIpv6(ip: string): number[] | null {
  if (net.isIP(ip) !== 6 || ip.includes('%')) return null;
  let s = ip.toLowerCase();
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!net.isIPv4(tail)) return null;
    const [a, b, c, d] = tail.split('.').map(Number);
    s = `${s.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (part: string): number[] =>
    part === '' ? [] : part.split(':').map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  const head = groups(halves[0]);
  const rest = halves.length === 2 ? groups(halves[1]) : [];
  if ([...head, ...rest].some(Number.isNaN)) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const fill = 8 - head.length - rest.length;
  if (fill < 1) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...rest];
}

function embeddedIpv4(h: number[], at: number): string {
  return `${h[at] >> 8}.${h[at] & 0xff}.${h[at + 1] >> 8}.${h[at + 1] & 0xff}`;
}

function allZero(h: number[], from: number, to: number): boolean {
  return h.slice(from, to).every((g) => g === 0);
}

function isPublicIpv6(h: number[]): boolean {
  if (allZero(h, 0, 5) && h[5] === 0xffff) return isPublicIpv4(embeddedIpv4(h, 6));
  if (allZero(h, 0, 4) && h[4] === 0xffff && h[5] === 0) return isPublicIpv4(embeddedIpv4(h, 6));
  if (h[0] === 0x64 && h[1] === 0xff9b && allZero(h, 2, 6)) return isPublicIpv4(embeddedIpv4(h, 6));
  if ((h[0] & 0xe000) !== 0x2000) return false;
  if (h[0] === 0x2001 && h[1] < 0x0200) return false;
  if (h[0] === 0x2001 && h[1] === 0x0db8) return false;
  if (h[0] === 0x2002) return isPublicIpv4(embeddedIpv4(h, 1));
  if (h[0] === 0x3fff && h[1] < 0x1000) return false;
  return true;
}
