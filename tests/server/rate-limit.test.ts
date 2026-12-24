import { describe, expect, it } from 'vitest';
import { hmacSha256 } from '@/lib/security/crypto';
import {
  POLICIES,
  RATE_RECORD_RETENTION_MS,
  consumeRateLimit,
  type RateLimitIncrementInput,
  type RateLimitStore,
} from '@/server/rate-limit/limiter';
import { getClientIp, hashIp } from '@/server/request-ip';

class InMemoryRateLimitStore implements RateLimitStore {
  private readonly counts = new Map<string, number>();
  readonly increments: RateLimitIncrementInput[] = [];
  readonly deleteCalls: Date[] = [];

  async increment(input: RateLimitIncrementInput): Promise<number> {
    this.increments.push(input);
    const key = `${input.keyHash}\u0000${input.action}\u0000${input.windowStart.toISOString()}`;
    const next = (this.counts.get(key) ?? 0) + 1;
    this.counts.set(key, next);
    return next;
  }

  async deleteOlderThan(cutoff: Date): Promise<void> {
    this.deleteCalls.push(cutoff);
  }
}

describe('POLICIES', () => {
  it('defines the required verification limits and retention period', () => {
    expect(POLICIES).toEqual({
      verificationCreatePerIpHour: { limit: 10, windowMs: 3_600_000 },
      verificationCheckPerIpHour: { limit: 30, windowMs: 3_600_000 },
      verificationCheckPerChallengeHour: { limit: 10, windowMs: 3_600_000 },
    });
    expect(RATE_RECORD_RETENTION_MS).toBe(86_400_000);
  });
});

describe('consumeRateLimit', () => {
  const policy = { limit: 10, windowMs: 3_600_000 };
  const t0 = new Date('2026-12-24T10:15:00.000Z');

  it('allows calls 1 through 10 and denies call 11 with retryAfterSeconds to the hour boundary', async () => {
    const store = new InMemoryRateLimitStore();
    for (let i = 1; i <= 10; i += 1) {
      await expect(
        consumeRateLimit({
          store,
          policy,
          keyHash: 'ip-hash',
          action: 'verification_create',
          now: t0,
        }),
      ).resolves.toEqual({ allowed: true, retryAfterSeconds: 2700 });
    }
    await expect(
      consumeRateLimit({
        store,
        policy,
        keyHash: 'ip-hash',
        action: 'verification_create',
        now: t0,
      }),
    ).resolves.toEqual({ allowed: false, retryAfterSeconds: 2700 });

    expect(store.increments).toHaveLength(11);
    expect(store.increments[0]).toEqual({
      keyHash: 'ip-hash',
      action: 'verification_create',
      windowStart: new Date('2026-12-24T10:00:00.000Z'),
      now: t0,
    });
    expect(store.deleteCalls).toHaveLength(0);
  });

  it('starts a fresh window at the next hour boundary', async () => {
    const store = new InMemoryRateLimitStore();
    for (let i = 0; i < 10; i += 1) {
      await consumeRateLimit({
        store,
        policy,
        keyHash: 'ip-hash',
        action: 'verification_create',
        now: t0,
      });
    }

    const t1 = new Date('2026-12-24T11:00:00.000Z');
    await expect(
      consumeRateLimit({
        store,
        policy,
        keyHash: 'ip-hash',
        action: 'verification_create',
        now: t1,
      }),
    ).resolves.toEqual({ allowed: true, retryAfterSeconds: 3600 });
    expect(store.increments.at(-1)?.windowStart).toEqual(t1);

    for (let i = 2; i <= 10; i += 1) {
      await expect(
        consumeRateLimit({
          store,
          policy,
          keyHash: 'ip-hash',
          action: 'verification_create',
          now: t1,
        }),
      ).resolves.toMatchObject({ allowed: true });
    }
    await expect(
      consumeRateLimit({
        store,
        policy,
        keyHash: 'ip-hash',
        action: 'verification_create',
        now: t1,
      }),
    ).resolves.toEqual({ allowed: false, retryAfterSeconds: 3600 });
  });

  it('tracks separate buckets per key and action', async () => {
    const store = new InMemoryRateLimitStore();
    const tiny = { limit: 1, windowMs: 60_000 };

    await expect(
      consumeRateLimit({ store, policy: tiny, keyHash: 'ip-a', action: 'act', now: t0 }),
    ).resolves.toMatchObject({ allowed: true });
    await expect(
      consumeRateLimit({ store, policy: tiny, keyHash: 'ip-a', action: 'act', now: t0 }),
    ).resolves.toMatchObject({ allowed: false });
    await expect(
      consumeRateLimit({ store, policy: tiny, keyHash: 'ip-b', action: 'act', now: t0 }),
    ).resolves.toMatchObject({ allowed: true });
    await expect(
      consumeRateLimit({ store, policy: tiny, keyHash: 'ip-a', action: 'other', now: t0 }),
    ).resolves.toMatchObject({ allowed: true });
  });

  it('aligns windows to the epoch and rounds retryAfterSeconds up with a minimum of 1', async () => {
    const store = new InMemoryRateLimitStore();
    const perMinute = { limit: 1, windowMs: 60_000 };
    const at = new Date('2026-12-24T10:15:30.250Z');

    await consumeRateLimit({ store, policy: perMinute, keyHash: 'k', action: 'a', now: at });
    expect(store.increments[0].windowStart).toEqual(new Date('2026-12-24T10:15:00.000Z'));
    await expect(
      consumeRateLimit({ store, policy: perMinute, keyHash: 'k', action: 'a', now: at }),
    ).resolves.toEqual({ allowed: false, retryAfterSeconds: 30 });

    const nearEnd = new Date('2026-12-24T10:15:59.500Z');
    await expect(
      consumeRateLimit({ store, policy: perMinute, keyHash: 'k', action: 'a', now: nearEnd }),
    ).resolves.toEqual({ allowed: false, retryAfterSeconds: 1 });
  });
});

describe('hashIp', () => {
  it('hashes IPs deterministically as 64-character hex HMAC without exposing the IP', () => {
    const hash = hashIp('secret', '203.0.113.9');
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).toBe(hashIp('secret', '203.0.113.9'));
    expect(hash).toBe(hmacSha256('secret', 'ip:203.0.113.9', 'hex'));
    expect(hash).not.toBe('203.0.113.9');
    expect(hash).not.toContain('203.0.113.9');
    expect(hashIp('secret', '203.0.113.10')).not.toBe(hash);
    expect(hashIp('other-secret', '203.0.113.9')).not.toBe(hash);
  });
});

describe('getClientIp', () => {
  it('returns the first x-forwarded-for value', () => {
    expect(
      getClientIp(
        new Request('http://x', { headers: { 'x-forwarded-for': '203.0.113.9, 10.0.0.1' } }),
      ),
    ).toBe('203.0.113.9');
    expect(
      getClientIp(
        new Request('http://x', {
          headers: { 'x-forwarded-for': '  203.0.113.9 , 10.0.0.1 ' },
        }),
      ),
    ).toBe('203.0.113.9');
    expect(
      getClientIp(
        new Request('http://x', { headers: { 'x-forwarded-for': '2001:db8::1, 10.0.0.1' } }),
      ),
    ).toBe('2001:db8::1');
  });

  it('ignores empty leading x-forwarded-for values', () => {
    expect(
      getClientIp(
        new Request('http://x', { headers: { 'x-forwarded-for': ', 203.0.113.9, 10.0.0.1' } }),
      ),
    ).toBe('203.0.113.9');
    expect(
      getClientIp(new Request('http://x', { headers: { 'x-forwarded-for': ' , 203.0.113.9' } })),
    ).toBe('203.0.113.9');
  });

  it('falls back to x-real-ip and then to unknown', () => {
    expect(
      getClientIp(new Request('http://x', { headers: { 'x-real-ip': '198.51.100.7' } })),
    ).toBe('198.51.100.7');
    expect(
      getClientIp(new Request('http://x', { headers: { 'x-real-ip': ' 198.51.100.7 ' } })),
    ).toBe('198.51.100.7');
    expect(
      getClientIp(
        new Request('http://x', {
          headers: { 'x-forwarded-for': '  ', 'x-real-ip': '198.51.100.7' },
        }),
      ),
    ).toBe('198.51.100.7');
    expect(
      getClientIp(
        new Request('http://x', {
          headers: { 'x-forwarded-for': '203.0.113.9', 'x-real-ip': '198.51.100.7' },
        }),
      ),
    ).toBe('203.0.113.9');
    expect(getClientIp(new Request('http://x'))).toBe('unknown');
    expect(
      getClientIp(
        new Request('http://x', {
          headers: { 'x-forwarded-for': ' , ', 'x-real-ip': '  ' },
        }),
      ),
    ).toBe('unknown');
  });
});
