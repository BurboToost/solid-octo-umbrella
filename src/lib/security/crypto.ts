import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export { randomUUID } from 'node:crypto';

export type HmacEncoding = 'hex' | 'base64' | 'base64url';

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function hmacSha256(
  key: string,
  value: string,
  encoding: HmacEncoding = 'base64url',
): string {
  return createHmac('sha256', key).update(value, 'utf8').digest(encoding);
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

export function constantTimeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  if (left.length !== right.length) {
    return false;
  }
  return timingSafeEqual(left, right);
}
