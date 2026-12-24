import { constantTimeEqual, hmacSha256 } from '@/lib/security/crypto';

export const VERIFY_FILE_PATH = '/.well-known/site-scan-verify.txt';

const VERIFY_FILE_PREFIX = 'site-scan-verify=';

export function deriveVerificationToken(appSecret: string, challengeId: string): string {
  return hmacSha256(appSecret, `verify:${challengeId}`, 'base64url');
}

export function renderVerificationFile(token: string): string {
  return `${VERIFY_FILE_PREFIX}${token}\n`;
}

export function verifyFileMatches(body: Buffer | string, token: string): boolean {
  if (token.length === 0) {
    return false;
  }
  const text = typeof body === 'string' ? body : body.toString('utf8');
  return constantTimeEqual(text.trim(), `${VERIFY_FILE_PREFIX}${token}`);
}
