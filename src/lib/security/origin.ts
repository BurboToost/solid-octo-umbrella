import ipaddr from 'ipaddr.js';
import { isPublicAddress } from './ip';

export type OriginErrorCode =
  | 'empty_input'
  | 'invalid_url'
  | 'unsupported_scheme'
  | 'credentials_not_allowed'
  | 'non_standard_port'
  | 'blocked_host'
  | 'cross_origin';

export const ORIGIN_ERROR_MESSAGES: Record<OriginErrorCode, string> = {
  empty_input: 'Enter a website address.',
  invalid_url: 'Enter a valid public website address.',
  unsupported_scheme: 'Only http and https website addresses are supported.',
  credentials_not_allowed: 'Website addresses cannot include a username or password.',
  non_standard_port: 'Only standard web ports (80 and 443) are supported.',
  blocked_host: 'This address points to a local or private host, which cannot be used.',
  cross_origin: 'The address must use the same origin as the verified site.',
};

export class OriginValidationError extends Error {
  readonly code: OriginErrorCode;

  constructor(code: OriginErrorCode) {
    super(ORIGIN_ERROR_MESSAGES[code]);
    this.name = 'OriginValidationError';
    this.code = code;
  }
}

export interface NormalizedOrigin {
  origin: string;
  protocol: 'http:' | 'https:';
  hostname: string;
  port: 80 | 443;
}

export type NormalizeOriginResult =
  | { ok: true; value: NormalizedOrigin }
  | { ok: false; code: OriginErrorCode };

const SCHEME_PREFIX = /^[a-z][a-z0-9+.-]*:\/\//i;
const HOSTNAME_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function parseUrl(raw: string): { ok: true; url: URL } | { ok: false; code: OriginErrorCode } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, code: 'empty_input' };
  }

  const candidate = SCHEME_PREFIX.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    return { ok: true, url: new URL(candidate) };
  } catch {
    return { ok: false, code: 'invalid_url' };
  }
}

function isValidDomainName(hostname: string): boolean {
  if (hostname.length === 0 || hostname.length > 253) {
    return false;
  }
  // Single-label names are internal hosts, not public websites.
  if (!hostname.includes('.')) {
    return false;
  }
  return hostname.split('.').every((label) => HOSTNAME_LABEL.test(label));
}

function validateParsedUrl(url: URL): OriginErrorCode | null {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return 'unsupported_scheme';
  }
  if (url.username !== '' || url.password !== '') {
    return 'credentials_not_allowed';
  }
  if (url.port !== '') {
    return 'non_standard_port';
  }

  const hostname = url.hostname;
  if (hostname.length === 0) {
    return 'invalid_url';
  }
  if (hostname.endsWith('.')) {
    return 'blocked_host';
  }
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    return 'blocked_host';
  }

  const bareHostname =
    hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
  if (ipaddr.isValid(bareHostname)) {
    return isPublicAddress(hostname) ? null : 'blocked_host';
  }
  if (!isValidDomainName(hostname)) {
    return 'invalid_url';
  }

  return null;
}

export function normalizeOrigin(input: string): NormalizeOriginResult {
  const parsed = parseUrl(input);
  if (!parsed.ok) {
    return parsed;
  }

  const errorCode = validateParsedUrl(parsed.url);
  if (errorCode) {
    return { ok: false, code: errorCode };
  }

  const protocol: 'http:' | 'https:' = parsed.url.protocol === 'http:' ? 'http:' : 'https:';
  const port: 80 | 443 = protocol === 'http:' ? 80 : 443;
  return {
    ok: true,
    value: {
      origin: parsed.url.origin,
      protocol,
      hostname: parsed.url.hostname,
      port,
    },
  };
}

export function validateFetchUrl(raw: string, allowedOrigin?: string): URL {
  const parsed = parseUrl(raw);
  if (!parsed.ok) {
    throw new OriginValidationError(parsed.code);
  }

  const errorCode = validateParsedUrl(parsed.url);
  if (errorCode) {
    throw new OriginValidationError(errorCode);
  }

  if (allowedOrigin !== undefined && parsed.url.origin !== allowedOrigin) {
    throw new OriginValidationError('cross_origin');
  }

  return parsed.url;
}
