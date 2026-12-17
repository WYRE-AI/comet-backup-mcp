import { describe, expect, it, vi } from 'vitest';
import { promises as dns } from 'node:dns';
import {
  buildPinnedLookup,
  isPublicIp,
  rejectIfRedirect,
  validateVendorBaseUrl,
} from '../ssrf.js';
import { SsrfError } from '../types.js';

describe('isPublicIp', () => {
  it.each([
    ['8.8.8.8', true],
    ['1.1.1.1', true],
    ['127.0.0.1', false],
    ['10.0.0.1', false],
    ['192.168.1.1', false],
    ['172.16.5.5', false],
    ['169.254.169.254', false],
    ['100.64.0.1', false],
    ['0.0.0.0', false],
    ['::1', false],
    ['fe80::1', false],
    ['fc00::1', false],
    ['2001:4860:4860::8888', true],
  ])('%s -> %s', (ip, ok) => {
    expect(isPublicIp(ip)).toBe(ok);
  });
});

describe('validateVendorBaseUrl', () => {
  it('rejects non-https', async () => {
    await expect(validateVendorBaseUrl('http://example.com')).rejects.toThrow(/https/i);
  });

  it('rejects invalid URL', async () => {
    await expect(validateVendorBaseUrl('not-a-url')).rejects.toThrow(SsrfError);
  });

  it('rejects URL userinfo', async () => {
    await expect(validateVendorBaseUrl('https://user:pass@example.com')).rejects.toThrow(/credentials/i);
  });

  it('rejects literal private IP', async () => {
    await expect(validateVendorBaseUrl('https://127.0.0.1')).rejects.toThrow(/non-public/i);
    await expect(validateVendorBaseUrl('https://169.254.169.254')).rejects.toThrow(/non-public/i);
    await expect(validateVendorBaseUrl('https://10.1.2.3')).rejects.toThrow(/non-public/i);
  });

  it('rejects hostname that resolves to private IP', async () => {
    const spy4 = vi.spyOn(dns, 'resolve4').mockResolvedValue(['10.0.0.9']);
    const spy6 = vi.spyOn(dns, 'resolve6').mockRejectedValue(Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }));
    await expect(validateVendorBaseUrl('https://evil.example')).rejects.toThrow(/non-public/i);
    spy4.mockRestore();
    spy6.mockRestore();
  });

  it('accepts hostname with only public A records and returns origin', async () => {
    const spy4 = vi.spyOn(dns, 'resolve4').mockResolvedValue(['93.184.216.34']);
    const spy6 = vi.spyOn(dns, 'resolve6').mockRejectedValue(Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }));
    await expect(validateVendorBaseUrl('https://example.com/api/v1')).resolves.toBe('https://example.com');
    spy4.mockRestore();
    spy6.mockRestore();
  });
});

describe('rejectIfRedirect', () => {
  it('throws on 3xx', () => {
    expect(() => rejectIfRedirect(new Response(null, { status: 302 }))).toThrow(/redirect/i);
    expect(() => rejectIfRedirect(new Response(null, { status: 301 }))).toThrow(/redirect/i);
  });

  it('allows 2xx', () => {
    expect(() => rejectIfRedirect(new Response('{}', { status: 200 }))).not.toThrow();
  });
});

describe('buildPinnedLookup', () => {
  it('always returns pinned addresses', async () => {
    const lookup = buildPinnedLookup(['203.0.113.10']);
    const result = await new Promise<{ address: string; family: number }>((resolve, reject) => {
      lookup('anything.example', { family: 4 }, (err, address, family) => {
        if (err) reject(err);
        else resolve({ address: address as string, family: family! });
      });
    });
    expect(result).toEqual({ address: '203.0.113.10', family: 4 });
  });
});
