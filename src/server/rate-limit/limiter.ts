export interface RateLimitPolicy {
  limit: number;
  windowMs: number;
}

export interface RateLimitIncrementInput {
  keyHash: string;
  action: string;
  windowStart: Date;
  now: Date;
}

export interface RateLimitStore {
  increment(input: RateLimitIncrementInput): Promise<number>;
  deleteOlderThan(cutoff: Date): Promise<void>;
}

export interface RateLimitDecision {
  allowed: boolean;
  retryAfterSeconds: number;
}

export interface ConsumeRateLimitInput {
  store: RateLimitStore;
  policy: RateLimitPolicy;
  keyHash: string;
  action: string;
  now: Date;
}

export const RATE_RECORD_RETENTION_MS = 86_400_000;

export const POLICIES = {
  verificationCreatePerIpHour: { limit: 10, windowMs: 3_600_000 },
  verificationCheckPerIpHour: { limit: 30, windowMs: 3_600_000 },
  verificationCheckPerChallengeHour: { limit: 10, windowMs: 3_600_000 },
} satisfies Record<string, RateLimitPolicy>;

export async function consumeRateLimit({
  store,
  policy,
  keyHash,
  action,
  now,
}: ConsumeRateLimitInput): Promise<RateLimitDecision> {
  const windowStartMs = Math.floor(now.getTime() / policy.windowMs) * policy.windowMs;
  const count = await store.increment({
    keyHash,
    action,
    windowStart: new Date(windowStartMs),
    now,
  });
  const allowed = count <= policy.limit;
  const retryAfterSeconds = Math.max(
    1,
    Math.ceil((windowStartMs + policy.windowMs - now.getTime()) / 1000),
  );
  return { allowed, retryAfterSeconds };
}
