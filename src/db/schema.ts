import { sql } from 'drizzle-orm';
import {
  check,
  index,
  integer,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';

const timestampColumn = (name: string) =>
  timestamp(name, { withTimezone: true, mode: 'date' });

export const verifications = pgTable(
  'verifications',
  {
    id: uuid('id').primaryKey(),
    origin: text('origin').notNull(),
    sessionHash: text('session_hash').notNull(),
    status: text('status', { enum: ['pending', 'verified'] }).notNull(),
    createdAt: timestampColumn('created_at').notNull(),
    expiresAt: timestampColumn('expires_at').notNull(),
    verifiedAt: timestampColumn('verified_at'),
    checkInFlightUntil: timestampColumn('check_in_flight_until'),
  },
  (t) => [
    check('verifications_status_check', sql`${t.status} in ('pending','verified')`),
    index('verifications_session_origin_status_idx').on(
      t.sessionHash,
      t.origin,
      t.status,
    ),
    index('verifications_expires_at_idx').on(t.expiresAt),
  ],
);

export const rateLimitBuckets = pgTable(
  'rate_limit_buckets',
  {
    keyHash: text('key_hash').notNull(),
    action: text('action').notNull(),
    windowStart: timestampColumn('window_start').notNull(),
    count: integer('count').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.keyHash, t.action, t.windowStart] }),
    index('rate_limit_buckets_window_start_idx').on(t.windowStart),
  ],
);
