import { randomToken, sha256Hex } from '@/lib/security/crypto';

export const SESSION_COOKIE_NAME = 'vscan_session';
export const SESSION_TTL_SECONDS = 2_592_000;

const SESSION_SECRET_BYTES = 32;
const SESSION_SECRET_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function generateSessionSecret(): string {
  return randomToken(SESSION_SECRET_BYTES);
}

export function isPlausibleSessionSecret(value?: string): value is string {
  if (typeof value !== 'string' || !SESSION_SECRET_PATTERN.test(value)) {
    return false;
  }
  return Buffer.from(value, 'base64url').length === SESSION_SECRET_BYTES;
}

export function hashSessionSecret(secret: string): string {
  return sha256Hex(secret);
}

export function parseCookieHeader(
  header: string | null | undefined,
  name: string,
): string | undefined {
  if (!header) {
    return undefined;
  }
  for (const part of header.split(';')) {
    const pair = part.trim();
    if (pair.length === 0) {
      continue;
    }
    const equals = pair.indexOf('=');
    if (equals === -1) {
      continue;
    }
    const cookieName = pair.slice(0, equals).trim();
    if (cookieName === name) {
      return pair.slice(equals + 1).trim();
    }
  }
  return undefined;
}

export function buildSessionCookie(secret: string): string {
  return `${SESSION_COOKIE_NAME}=${secret}; Path=/; Max-Age=${SESSION_TTL_SECONDS}; HttpOnly; Secure; SameSite=Lax`;
}
