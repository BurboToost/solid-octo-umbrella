import { and, desc, eq, gt, isNull, lte, or } from 'drizzle-orm';
import type { Database } from './client';
import { verifications } from './schema';
import type { VerificationRecord, VerificationRepository } from '@/server/verification/types';

type VerificationRow = typeof verifications.$inferSelect;
type VerificationStatus = VerificationRecord['status'];

function toRecord(row: VerificationRow): VerificationRecord {
  return {
    id: row.id,
    origin: row.origin,
    sessionHash: row.sessionHash,
    status: row.status,
    createdAt: row.createdAt,
    expiresAt: row.expiresAt,
    verifiedAt: row.verifiedAt,
    checkInFlightUntil: row.checkInFlightUntil,
  };
}

export class DrizzleVerificationRepository implements VerificationRepository {
  constructor(private readonly db: Database) {}

  async deleteExpired(now: Date): Promise<void> {
    await this.db.delete(verifications).where(lte(verifications.expiresAt, now));
  }

  async deletePending(sessionHash: string, origin: string): Promise<void> {
    await this.db
      .delete(verifications)
      .where(
        and(
          eq(verifications.sessionHash, sessionHash),
          eq(verifications.origin, origin),
          eq(verifications.status, 'pending'),
        ),
      );
  }

  async findActivePending(
    sessionHash: string,
    origin: string,
    now: Date,
  ): Promise<VerificationRecord | null> {
    return this.findActive(sessionHash, origin, 'pending', now);
  }

  async findActiveVerified(
    sessionHash: string,
    origin: string,
    now: Date,
  ): Promise<VerificationRecord | null> {
    return this.findActive(sessionHash, origin, 'verified', now);
  }

  async findById(id: string): Promise<VerificationRecord | null> {
    const [row] = await this.db
      .select()
      .from(verifications)
      .where(eq(verifications.id, id))
      .limit(1);
    return row ? toRecord(row) : null;
  }

  async insert(record: VerificationRecord): Promise<void> {
    await this.db.insert(verifications).values({
      id: record.id,
      origin: record.origin,
      sessionHash: record.sessionHash,
      status: record.status,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      verifiedAt: record.verifiedAt,
      checkInFlightUntil: record.checkInFlightUntil,
    });
  }

  async tryClaimCheck(
    id: string,
    now: Date,
    leaseUntil: Date,
  ): Promise<VerificationRecord | null> {
    const [row] = await this.db
      .update(verifications)
      .set({ checkInFlightUntil: leaseUntil })
      .where(
        and(
          eq(verifications.id, id),
          eq(verifications.status, 'pending'),
          gt(verifications.expiresAt, now),
          or(
            isNull(verifications.checkInFlightUntil),
            lte(verifications.checkInFlightUntil, now),
          ),
        ),
      )
      .returning();
    return row ? toRecord(row) : null;
  }

  async releaseCheck(id: string, leaseUntil: Date): Promise<void> {
    await this.db
      .update(verifications)
      .set({ checkInFlightUntil: null })
      .where(
        and(
          eq(verifications.id, id),
          eq(verifications.checkInFlightUntil, leaseUntil),
        ),
      );
  }

  async markVerified(
    id: string,
    verifiedAt: Date,
    expiresAt: Date,
  ): Promise<VerificationRecord | null> {
    const [row] = await this.db
      .update(verifications)
      .set({
        status: 'verified',
        verifiedAt,
        expiresAt,
        checkInFlightUntil: null,
      })
      .where(
        and(
          eq(verifications.id, id),
          eq(verifications.status, 'pending'),
          gt(verifications.expiresAt, verifiedAt),
        ),
      )
      .returning();
    return row ? toRecord(row) : null;
  }

  private async findActive(
    sessionHash: string,
    origin: string,
    status: VerificationStatus,
    now: Date,
  ): Promise<VerificationRecord | null> {
    const [row] = await this.db
      .select()
      .from(verifications)
      .where(
        and(
          eq(verifications.sessionHash, sessionHash),
          eq(verifications.origin, origin),
          eq(verifications.status, status),
          gt(verifications.expiresAt, now),
        ),
      )
      .orderBy(desc(verifications.createdAt))
      .limit(1);
    return row ? toRecord(row) : null;
  }
}
