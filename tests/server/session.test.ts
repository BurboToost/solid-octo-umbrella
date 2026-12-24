import { describe, expect, it } from 'vitest';
import { sha256Hex } from '@/lib/security/crypto';
import {
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  buildSessionCookie,
  generateSessionSecret,
  hashSessionSecret,
  isPlausibleSessionSecret,
  parseCookieHeader,
} from '@/server/session';

describe('session secret', () => {
  it('uses the required cookie name and 30-day TTL', () => {
    expect(SESSION_COOKIE_NAME).toBe('vscan_session');
    expect(SESSION_TTL_SECONDS).toBe(2_592_000);
  });

  it('generates a 43-character base64url secret decoding to 32 bytes', () => {
    const secret = generateSessionSecret();
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(isPlausibleSessionSecret(secret)).toBe(true);
    expect(Buffer.from(secret, 'base64url')).toHaveLength(32);
    expect(generateSessionSecret()).not.toBe(secret);
  });

  it('accepts only 43 base64url characters that decode to 32 bytes', () => {
    const secret = generateSessionSecret();
    expect(isPlausibleSessionSecret(secret)).toBe(true);
    expect(isPlausibleSessionSecret('short')).toBe(false);
    expect(isPlausibleSessionSecret(undefined)).toBe(false);
    expect(isPlausibleSessionSecret('')).toBe(false);
    expect(isPlausibleSessionSecret(secret.slice(0, 42))).toBe(false);
    expect(isPlausibleSessionSecret(`${secret}A`)).toBe(false);
    expect(isPlausibleSessionSecret(`${secret.slice(0, 42)}+`)).toBe(false);
    expect(isPlausibleSessionSecret(`${secret.slice(0, 42)}/`)).toBe(false);
    expect(isPlausibleSessionSecret(`${secret.slice(0, 42)}=`)).toBe(false);
    expect(isPlausibleSessionSecret(` ${secret}`)).toBe(false);
    expect(isPlausibleSessionSecret(`${secret} `)).toBe(false);
    expect(isPlausibleSessionSecret(null as unknown as undefined)).toBe(false);
  });

  it('hashes session secrets with SHA-256 hex and never returns the secret itself', () => {
    const secret = generateSessionSecret();
    expect(hashSessionSecret(secret)).toMatch(/^[0-9a-f]{64}$/);
    expect(hashSessionSecret(secret)).not.toContain(secret);
    expect(hashSessionSecret(secret)).toBe(sha256Hex(secret));
  });
});

describe('buildSessionCookie', () => {
  it('builds the exact cookie string with security attributes', () => {
    const secret = generateSessionSecret();
    expect(buildSessionCookie(secret)).toBe(
      `vscan_session=${secret}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`,
    );
  });
});

describe('parseCookieHeader', () => {
  const secret = generateSessionSecret();

  it('extracts the named cookie from a header with multiple cookies', () => {
    expect(parseCookieHeader(`a=1; vscan_session=${secret}; b=2`, 'vscan_session')).toBe(secret);
    expect(parseCookieHeader(`vscan_session=${secret}; b=2`, 'vscan_session')).toBe(secret);
    expect(parseCookieHeader(`a=1; vscan_session=${secret}`, 'vscan_session')).toBe(secret);
    expect(parseCookieHeader(`a=1;   vscan_session=${secret}  ;b=2`, 'vscan_session')).toBe(secret);
  });

  it('returns undefined when the header or cookie is missing', () => {
    expect(parseCookieHeader(undefined, 'vscan_session')).toBeUndefined();
    expect(parseCookieHeader(null, 'vscan_session')).toBeUndefined();
    expect(parseCookieHeader('', 'vscan_session')).toBeUndefined();
    expect(parseCookieHeader('a=1; b=2', 'vscan_session')).toBeUndefined();
    expect(parseCookieHeader('vscan_session', 'vscan_session')).toBeUndefined();
    expect(parseCookieHeader('a=1;; b=2', 'vscan_session')).toBeUndefined();
  });

  it('compares the whole cookie name before the first equals sign', () => {
    expect(
      parseCookieHeader(`vscan_session_extra=x; vscan_session=${secret}`, 'vscan_session'),
    ).toBe(secret);
    expect(parseCookieHeader(`other=1; vscan_session_x=${secret}`, 'vscan_session')).toBeUndefined();
  });

  it('trims whitespace around names and values', () => {
    expect(parseCookieHeader(` vscan_session = ${secret} `, 'vscan_session')).toBe(secret);
  });

  it('keeps equals signs that appear in the value', () => {
    expect(parseCookieHeader('token=abc=def; other=1', 'token')).toBe('abc=def');
  });

  it('returns the first matching cookie and an empty string for an empty value', () => {
    expect(parseCookieHeader(`vscan_session=first; vscan_session=${secret}`, 'vscan_session')).toBe(
      'first',
    );
    expect(parseCookieHeader('vscan_session=', 'vscan_session')).toBe('');
  });
});
