import { describe, expect, it } from 'vitest';
import { hmacSha256 } from '@/lib/security/crypto';
import { VERIFICATION_FAILURE_MESSAGES } from '@/lib/verification/messages';
import {
  VERIFY_FILE_PATH,
  deriveVerificationToken,
  renderVerificationFile,
  verifyFileMatches,
} from '@/lib/verification/token';

const APP_SECRET = 'a'.repeat(32);

describe('verification token', () => {
  it('uses the well-known verification file path', () => {
    expect(VERIFY_FILE_PATH).toBe('/.well-known/site-scan-verify.txt');
  });

  it('derives a deterministic 43-character base64url token from the challenge id', () => {
    const token = deriveVerificationToken(APP_SECRET, 'challenge-1');
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(deriveVerificationToken(APP_SECRET, 'challenge-1')).toBe(token);
    expect(deriveVerificationToken('b'.repeat(32), 'challenge-1')).not.toBe(token);
    expect(deriveVerificationToken(APP_SECRET, 'challenge-2')).not.toBe(token);
  });

  it('derives the token as base64url HMAC-SHA256 of verify:<challengeId>', () => {
    expect(deriveVerificationToken(APP_SECRET, 'challenge-1')).toBe(
      hmacSha256(APP_SECRET, 'verify:challenge-1', 'base64url'),
    );
  });

  it('renders the verification file with a trailing newline', () => {
    const token = deriveVerificationToken(APP_SECRET, 'challenge-1');
    expect(renderVerificationFile(token)).toBe(`site-scan-verify=${token}\n`);
  });

  describe('verifyFileMatches', () => {
    const token = deriveVerificationToken(APP_SECRET, 'challenge-1');

    it('matches the exact file content', () => {
      expect(verifyFileMatches(`site-scan-verify=${token}`, token)).toBe(true);
      expect(verifyFileMatches(`site-scan-verify=${token}\n`, token)).toBe(true);
    });

    it('matches after trimming surrounding whitespace', () => {
      expect(verifyFileMatches(`  site-scan-verify=${token}\r\n`, token)).toBe(true);
      expect(verifyFileMatches(`\n\tsite-scan-verify=${token}  \n\n`, token)).toBe(true);
    });

    it('accepts Buffer bodies and decodes them as UTF-8', () => {
      expect(verifyFileMatches(Buffer.from(`  site-scan-verify=${token}\r\n`), token)).toBe(
        true,
      );
      expect(verifyFileMatches(Buffer.from('site-scan-verify=wrong'), token)).toBe(false);
      expect(verifyFileMatches(Buffer.from([0xff, 0xfe, 0x00]), token)).toBe(false);
    });

    it('rejects extra lines, extra text, wrong tokens, and empty bodies', () => {
      expect(verifyFileMatches(`site-scan-verify=${token}\nextra`, token)).toBe(false);
      expect(verifyFileMatches(`prefix site-scan-verify=${token}`, token)).toBe(false);
      expect(verifyFileMatches('site-scan-verify=wrong', token)).toBe(false);
      expect(verifyFileMatches('', token)).toBe(false);
      expect(verifyFileMatches('   \n', token)).toBe(false);
      expect(verifyFileMatches(token, token)).toBe(false);
    });

    it('rejects a different challenge token of the same length', () => {
      const other = deriveVerificationToken(APP_SECRET, 'challenge-2');
      expect(verifyFileMatches(`site-scan-verify=${other}`, token)).toBe(false);
    });

    it('rejects an empty token', () => {
      expect(verifyFileMatches('site-scan-verify=', '')).toBe(false);
    });
  });
});

describe('VERIFICATION_FAILURE_MESSAGES', () => {
  const reasons = [
    'http_error',
    'redirected',
    'file_too_large',
    'content_mismatch',
    'blocked_target',
    'tls_error',
    'timeout',
    'unreachable',
  ] as const;

  it('covers every failure reason with a non-empty message', () => {
    expect(Object.keys(VERIFICATION_FAILURE_MESSAGES).sort()).toEqual([...reasons].sort());
    for (const reason of reasons) {
      expect(VERIFICATION_FAILURE_MESSAGES[reason].trim().length).toBeGreaterThan(0);
    }
  });

  it('uses the required plain-language wording for key failures', () => {
    expect(VERIFICATION_FAILURE_MESSAGES.redirected).toContain(
      'must be served directly with HTTP 200 and no redirect',
    );
    expect(VERIFICATION_FAILURE_MESSAGES.file_too_large).toContain('larger than 1 KB');
    expect(VERIFICATION_FAILURE_MESSAGES.content_mismatch).toContain(
      'contents did not match this verification code',
    );
  });
});
