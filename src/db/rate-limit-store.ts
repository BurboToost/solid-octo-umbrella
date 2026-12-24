import { lt, sql } from 'drizzle-orm';
import type { Database } from './client';
import { rateLimitBuckets } from './schema';
import type {
  RateLimitIncrementInput,
  RateLimitStore,
} from '@/server/rate-limit/limiter';

export class DrizzleRateLimitStore implements RateLimitStore {
  constructor(private readonly db: Database) {}

  async increment(input: RateLimitIncrementInput): Promise<number> {
    const [row] = await this.db
      .insert(rateLimitBuckets)
      .values({
        keyHash: input.keyHash,
        action: input.action,
        windowStart: input.windowStart,
        count: 1,
      })
      .onConflictDoUpdate({
        target: [
          rateLimitBuckets.keyHash,
          rateLimitBuckets.action,
          rateLimitBuckets.windowStart,
        ],
        set: { count: sql`${rateLimitBuckets.count} + 1` },
      })
      .returning({ count: rateLimitBuckets.count });

    if (!row) {
      throw new Error('Rate limit increment did not return a count.');
    }
    return row.count;
  }

  async deleteOlderThan(cutoff: Date): Promise<void> {
    await this.db
      .delete(rateLimitBuckets)
      .where(lt(rateLimitBuckets.windowStart, cutoff));
  }
}
