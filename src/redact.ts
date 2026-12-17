/** Output hygiene: redact secrets, then truncate. Never log credentials. */

export const REDACTED = '[REDACTED]';

const CREDENTIAL_KEYS = new Set([
  'authorization',
  'accesstoken',
  'apitoken',
  'password',
  'secret',
  'apikey',
  'authtoken',
  'token',
  'sessionkey',
  'readwritekey',
  'partnerkey',
  'privatekey',
  'xcometapitoken',
  'xgateway-s2s',
  'xgateways2s',
]);

const MAX_KEY_CHARS = 128;

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[_-\s]/g, '');
}

function isCredentialKey(key: string): boolean {
  if (key.length > MAX_KEY_CHARS) return true;
  const n = normalizeKey(key);
  if (CREDENTIAL_KEYS.has(n)) return true;
  return n.includes('password') || n.includes('apitoken') || n.includes('secret') || n.endsWith('token');
}

function redactValue(value: unknown, extras: readonly (string | undefined)[]): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactText(value, extras);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, extras));
  if (typeof value === 'object') {
    // Prototype-free so keys like "__proto__" stay own properties through redaction.
    const out = Object.create(null) as Record<string, unknown>;
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = isCredentialKey(k) ? REDACTED : redactValue(v, extras);
    }
    return out;
  }
  return String(value);
}

/** Exact-match redact of known secret strings, plus Bearer / JWT shapes. */
export function redactText(text: string, extras: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of extras) {
    if (secret && secret.length >= 8) {
      out = out.split(secret).join(REDACTED);
    }
  }
  out = out.replace(/Bearer\s+[A-Za-z0-9._\-+=/]+/gi, `Bearer ${REDACTED}`);
  out = out.replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, REDACTED);
  return out;
}

export function renderSafe(
  value: unknown,
  maxChars: number,
  extras: readonly (string | undefined)[] = [],
): string {
  let text: string;
  try {
    text = typeof value === 'string' ? value : JSON.stringify(redactValue(value, extras), null, 2);
  } catch {
    text = String(value);
  }
  text = redactText(text, extras);
  if (text.length <= maxChars) return text;
  return `${text.slice(0, maxChars)}\n…[truncated ${text.length - maxChars} chars]`;
}
