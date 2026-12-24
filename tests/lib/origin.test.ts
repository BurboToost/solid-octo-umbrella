import { describe, expect, it } from 'vitest';
import {
  ORIGIN_ERROR_MESSAGES,
  OriginValidationError,
  normalizeOrigin,
  validateFetchUrl,
  type OriginErrorCode,
} from '@/lib/security/origin';

function captureError(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error('Expected function to throw');
}

const allCodes: OriginErrorCode[] = [
  'empty_input',
  'invalid_url',
  'unsupported_scheme',
  'credentials_not_allowed',
  'non_standard_port',
  'blocked_host',
  'cross_origin',
];

describe('normalizeOrigin', () => {
  it('defaults to https and strips path, query, and fragment', () => {
    expect(normalizeOrigin('example.com/path?q=1#frag')).toEqual({
      ok: true,
      value: {
        origin: 'https://example.com',
        protocol: 'https:',
        hostname: 'example.com',
        port: 443,
      },
    });
  });

  it('lowercases scheme and host and drops explicit default https port', () => {
    expect(normalizeOrigin('HTTPS://Example.COM:443/a')).toMatchObject({
      ok: true,
      value: { origin: 'https://example.com' },
    });
  });

  it('accepts http on port 80', () => {
    expect(normalizeOrigin('http://example.com:80/a')).toMatchObject({
      ok: true,
      value: { origin: 'http://example.com', protocol: 'http:', port: 80 },
    });
  });

  it('defaults a bare www host to https', () => {
    expect(normalizeOrigin('www.example.com')).toMatchObject({
      ok: true,
      value: { origin: 'https://www.example.com' },
    });
  });

  it('accepts a public IPv6 literal origin', () => {
    expect(normalizeOrigin('https://[2606:4700:4700::1111]/path?q=1')).toMatchObject({
      ok: true,
      value: { origin: 'https://[2606:4700:4700::1111]', protocol: 'https:', port: 443 },
    });
  });

  it('rejects empty and whitespace-only input', () => {
    expect(normalizeOrigin('')).toMatchObject({ ok: false, code: 'empty_input' });
    expect(normalizeOrigin('   ')).toMatchObject({ ok: false, code: 'empty_input' });
  });

  it('rejects malformed and non-public hostnames', () => {
    expect(normalizeOrigin('http://')).toMatchObject({ ok: false, code: 'invalid_url' });
    expect(normalizeOrigin('not a url')).toMatchObject({ ok: false, code: 'invalid_url' });
    expect(normalizeOrigin('https://exa_mple.com')).toMatchObject({
      ok: false,
      code: 'invalid_url',
    });
    expect(normalizeOrigin('https://example..com')).toMatchObject({
      ok: false,
      code: 'invalid_url',
    });
    expect(normalizeOrigin('https://-bad.example')).toMatchObject({
      ok: false,
      code: 'invalid_url',
    });
    expect(normalizeOrigin('https://intranet')).toMatchObject({
      ok: false,
      code: 'invalid_url',
    });
  });

  it('rejects credentials with credentials_not_allowed', () => {
    expect(normalizeOrigin('https://user:pass@example.com')).toMatchObject({
      ok: false,
      code: 'credentials_not_allowed',
    });
    expect(normalizeOrigin('https://user@example.com')).toMatchObject({
      ok: false,
      code: 'credentials_not_allowed',
    });
    expect(normalizeOrigin('https://:pass@example.com')).toMatchObject({
      ok: false,
      code: 'credentials_not_allowed',
    });
  });

  it('rejects non-standard ports', () => {
    expect(normalizeOrigin('https://example.com:8443')).toMatchObject({
      ok: false,
      code: 'non_standard_port',
    });
    expect(normalizeOrigin('http://example.com:443')).toMatchObject({
      ok: false,
      code: 'non_standard_port',
    });
  });

  it('rejects unsupported schemes', () => {
    expect(normalizeOrigin('ftp://example.com')).toMatchObject({
      ok: false,
      code: 'unsupported_scheme',
    });
    expect(normalizeOrigin('javascript://example.com')).toMatchObject({
      ok: false,
      code: 'unsupported_scheme',
    });
  });

  it('rejects localhost, subdomains of localhost, and trailing dots', () => {
    expect(normalizeOrigin('http://localhost')).toMatchObject({
      ok: false,
      code: 'blocked_host',
    });
    expect(normalizeOrigin('http://LOCALHOST')).toMatchObject({
      ok: false,
      code: 'blocked_host',
    });
    expect(normalizeOrigin('https://app.localhost')).toMatchObject({
      ok: false,
      code: 'blocked_host',
    });
    expect(normalizeOrigin('https://example.com.')).toMatchObject({
      ok: false,
      code: 'blocked_host',
    });
  });

  it.each([
    'http://127.0.0.1',
    'http://2130706433',
    'http://0x7f000001',
    'http://[::1]',
    'http://[::ffff:127.0.0.1]',
    'http://169.254.169.254/latest',
  ])('rejects literal non-public address %s', (raw) => {
    expect(normalizeOrigin(raw)).toMatchObject({ ok: false, code: 'blocked_host' });
  });
});

describe('validateFetchUrl', () => {
  it('returns a URL that preserves path and query', () => {
    const url = validateFetchUrl('https://example.com/.well-known/site-scan-verify.txt?a=1');
    expect(url).toBeInstanceOf(URL);
    expect(url.href).toBe('https://example.com/.well-known/site-scan-verify.txt?a=1');
  });

  it('defaults to https when no scheme is given', () => {
    expect(validateFetchUrl('example.com/a?b=1', 'https://example.com').href).toBe(
      'https://example.com/a?b=1',
    );
  });

  it('accepts an address matching allowedOrigin', () => {
    expect(validateFetchUrl('https://example.com/x?y=1', 'https://example.com').href).toBe(
      'https://example.com/x?y=1',
    );
  });

  it('throws OriginValidationError for a non-standard port', () => {
    const error = captureError(() => validateFetchUrl('https://example.com:80/'));
    expect(error).toBeInstanceOf(OriginValidationError);
    expect(error).toBeInstanceOf(Error);
    expect((error as OriginValidationError).name).toBe('OriginValidationError');
    expect((error as OriginValidationError).code).toBe('non_standard_port');
  });

  it('rejects cross-origin addresses when allowedOrigin is supplied', () => {
    const error = captureError(() =>
      validateFetchUrl('https://evil.example/x', 'https://example.com'),
    );
    expect(error).toBeInstanceOf(OriginValidationError);
    expect((error as OriginValidationError).code).toBe('cross_origin');
    expect((error as Error).message).toMatch(/cross-origin|origin/i);
    expect((error as Error).message).not.toContain('evil.example');
  });

  it.each([
    ['', 'empty_input'],
    ['not a url', 'invalid_url'],
    ['ftp://example.com', 'unsupported_scheme'],
    ['https://user:pass@example.com', 'credentials_not_allowed'],
    ['https://example.com:8443', 'non_standard_port'],
    ['http://127.0.0.1', 'blocked_host'],
    ['http://localhost', 'blocked_host'],
    ['http://[::1]', 'blocked_host'],
    ['https://example.com.', 'blocked_host'],
  ] as const)('throws OriginValidationError for %s', (raw, code) => {
    const error = captureError(() => validateFetchUrl(raw));
    expect(error).toBeInstanceOf(OriginValidationError);
    expect((error as OriginValidationError).code).toBe(code);
    expect((error as Error).message).toBe(ORIGIN_ERROR_MESSAGES[code]);
  });
});

describe('ORIGIN_ERROR_MESSAGES', () => {
  it('covers every OriginErrorCode with plain English text', () => {
    expect(Object.keys(ORIGIN_ERROR_MESSAGES).sort()).toEqual([...allCodes].sort());
    for (const code of allCodes) {
      const message = ORIGIN_ERROR_MESSAGES[code];
      expect(typeof message).toBe('string');
      expect(message.trim().length).toBeGreaterThan(0);
    }
  });

  it('never echoes user input', () => {
    const marker = 'unique-host-marker.example';
    const result = normalizeOrigin(`https://${marker}:8443`);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(ORIGIN_ERROR_MESSAGES[result.code]).not.toContain(marker);
      expect(ORIGIN_ERROR_MESSAGES[result.code]).not.toContain('8443');
    }
  });
});
