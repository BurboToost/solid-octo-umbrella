import { hmacSha256 } from '@/lib/security/crypto';

export function getClientIp(request: Request): string {
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded) {
    for (const part of forwarded.split(',')) {
      const candidate = part.trim();
      if (candidate.length > 0) {
        return candidate;
      }
    }
  }
  const realIp = request.headers.get('x-real-ip')?.trim();
  if (realIp) {
    return realIp;
  }
  return 'unknown';
}

export function hashIp(appSecret: string, ip: string): string {
  return hmacSha256(appSecret, `ip:${ip}`, 'hex');
}
