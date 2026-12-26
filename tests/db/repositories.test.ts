import { randomUUID } from 'node:crypto';
import { beforeEach, describe, expect, it } from 'vitest';
import { createDatabase } from '@/db/client';
import { DrizzleRateLimitStore } from '@/db/rate-limit-store';
import { rateLimitBuckets, verifications } from '@/db/schema';
import { DrizzleVerificationRepository } from '@/db/verification-repository';
import type { VerificationRecord } from '@/server/verification/types';

// Integration suite: runs only when TEST_DATABASE_URL points at a migrated database
// (apply migrations with DATABASE_URL set and `npm run db:migrate` first).
const describeDb = process.env.TEST_DATABASE_URL ? describe : describe.skip;

describeDb('Neon repositories (integration; requires TEST_DATABASE_URL)', () => {
  const db = createDatabase(process.env.TEST_DATABASE_URL!);
  const repo = new DrizzleVerificationRepository(db);
  const rateLimitStore = new DrizzleRateLimitStore(db);

  const now = new Date('2026-12-24T10:00:00.000Z');
  const future = new Date('2026-12-25T10:00:00.000Z');

  function makeRecord(overrides: Partial<VerificationRecord> = {}): VerificationRecord {
    return {
      id: randomUUID(),
      origin: 'https://example.com',
      sessionHash: 'a'.repeat(64),
      status: 'pending',
      createdAt: now,
      expiresAt: future,
      verifiedAt: null,
      checkInFlightUntil: null,
      ...overrides,
    };
  }

  beforeEach(async () => {
    await db.delete(rateLimitBuckets);
    await db.delete(verifications);
  });

  describe('DrizzleVerificationRepository', () => {
    it('insert -> findById returns the same fields', async () => {
      const record = makeRecord({
        checkInFlightUntil: new Date(now.getTime() + 15_000),
      });

      await repo.insert(record);

      await expect(repo.findById(record.id)).resolves.toEqual(record);
      await expect(repo.findById(randomUUID())).resolves.toBeNull();
    });

    it('findActivePending returns the newest active pending row and ignores expired rows', async () => {
      const older = makeRecord({ createdAt: new Date(now.getTime() - 2_000) });
      const expired = makeRecord({
        createdAt: new Date(now.getTime() - 1_000),
        expiresAt: now,
      });
      const newest = makeRecord({ createdAt: now });
      await repo.insert(older);
      await repo.insert(expired);
      await repo.insert(newest);

      await expect(
        repo.findActivePending(newest.sessionHash, newest.origin, now),
      ).resolves.toEqual(newest);
      await expect(
        repo.findActivePending(newest.sessionHash, 'https://other.example', now),
      ).resolves.toBeNull();
      await expect(
        repo.findActivePending('b'.repeat(64), newest.origin, now),
      ).resolves.toBeNull();

      const expiredOnly = makeRecord({
        sessionHash: 'c'.repeat(64),
        expiresAt: now,
      });
      await repo.insert(expiredOnly);
      await expect(
        repo.findActivePending(expiredOnly.sessionHash, expiredOnly.origin, now),
      ).resolves.toBeNull();
    });

    it('findActiveVerified returns only active verified rows', async () => {
      const pending = makeRecord();
      const activeVerified = makeRecord({
        sessionHash: 'b'.repeat(64),
        status: 'verified',
        createdAt: new Date(now.getTime() - 1_000),
        verifiedAt: now,
      });
      const expiredVerified = makeRecord({
        sessionHash: 'c'.repeat(64),
        status: 'verified',
        createdAt: new Date(now.getTime() - 2_000),
        verifiedAt: new Date(now.getTime() - 1_500),
        expiresAt: now,
      });
      await repo.insert(pending);
      await repo.insert(activeVerified);
      await repo.insert(expiredVerified);

      await expect(
        repo.findActiveVerified(activeVerified.sessionHash, activeVerified.origin, now),
      ).resolves.toEqual(activeVerified);
      await expect(
        repo.findActiveVerified(pending.sessionHash, pending.origin, now),
      ).resolves.toBeNull();
      await expect(
        repo.findActiveVerified(expiredVerified.sessionHash, expiredVerified.origin, now),
      ).resolves.toBeNull();
      await expect(
        repo.findActivePending(activeVerified.sessionHash, activeVerified.origin, now),
      ).resolves.toBeNull();
    });

    it('tryClaimCheck grants one lease, rejects a concurrent claim, and allows claims after lease expiry or releaseCheck', async () => {
      const record = makeRecord();
      await repo.insert(record);

      const leaseUntil = new Date(now.getTime() + 15_000);
      const claimed = await repo.tryClaimCheck(record.id, now, leaseUntil);
      expect(claimed).toEqual({ ...record, checkInFlightUntil: leaseUntil });

      await expect(
        repo.tryClaimCheck(record.id, now, new Date(now.getTime() + 30_000)),
      ).resolves.toBeNull();
      await expect(
        repo.tryClaimCheck(record.id, new Date(now.getTime() + 10_000), leaseUntil),
      ).resolves.toBeNull();

      // A lease expiring exactly at `now` is claimable again.
      const secondLease = new Date(leaseUntil.getTime() + 15_000);
      await expect(repo.tryClaimCheck(record.id, leaseUntil, secondLease)).resolves.toEqual({
        ...record,
        checkInFlightUntil: secondLease,
      });

      // A stale lease from the previous holder must not clear the newer lease.
      await repo.releaseCheck(record.id, leaseUntil);
      await expect(repo.findById(record.id)).resolves.toEqual({
        ...record,
        checkInFlightUntil: secondLease,
      });

      await repo.releaseCheck(record.id, secondLease);
      await expect(repo.findById(record.id)).resolves.toEqual({
        ...record,
        checkInFlightUntil: null,
      });

      const thirdLease = new Date(leaseUntil.getTime() + 1_000);
      await expect(repo.tryClaimCheck(record.id, leaseUntil, thirdLease)).resolves.toEqual({
        ...record,
        checkInFlightUntil: thirdLease,
      });
    });

    it('releaseCheck clears only when id and lease match and ignores missing rows', async () => {
      const record = makeRecord();
      await repo.insert(record);
      const leaseUntil = new Date(now.getTime() + 30_000);
      await repo.tryClaimCheck(record.id, now, leaseUntil);

      await repo.releaseCheck(record.id, new Date(leaseUntil.getTime() + 1));
      await expect(repo.findById(record.id)).resolves.toEqual({
        ...record,
        checkInFlightUntil: leaseUntil,
      });

      await repo.releaseCheck(randomUUID(), leaseUntil);
      await repo.releaseCheck(record.id, new Date(leaseUntil));
      await expect(repo.findById(record.id)).resolves.toEqual({
        ...record,
        checkInFlightUntil: null,
      });
    });

    it('tryClaimCheck returns null for expired, verified, and missing rows', async () => {
      const expired = makeRecord({ expiresAt: now });
      const verified = makeRecord({
        sessionHash: 'b'.repeat(64),
        status: 'verified',
        verifiedAt: now,
      });
      await repo.insert(expired);
      await repo.insert(verified);
      const leaseUntil = new Date(now.getTime() + 15_000);

      await expect(repo.tryClaimCheck(expired.id, now, leaseUntil)).resolves.toBeNull();
      await expect(repo.tryClaimCheck(verified.id, now, leaseUntil)).resolves.toBeNull();
      await expect(repo.tryClaimCheck(randomUUID(), now, leaseUntil)).resolves.toBeNull();
    });

    it('markVerified verifies only active pending rows and clears the lease', async () => {
      const record = makeRecord({
        checkInFlightUntil: new Date(now.getTime() + 15_000),
      });
      await repo.insert(record);
      const verifiedAt = new Date(now.getTime() + 5_000);
      const newExpiresAt = new Date(verifiedAt.getTime() + 2_592_000_000);

      await expect(repo.markVerified(record.id, verifiedAt, newExpiresAt)).resolves.toEqual({
        ...record,
        status: 'verified',
        verifiedAt,
        expiresAt: newExpiresAt,
        checkInFlightUntil: null,
      });
      await expect(repo.findById(record.id)).resolves.toEqual({
        ...record,
        status: 'verified',
        verifiedAt,
        expiresAt: newExpiresAt,
        checkInFlightUntil: null,
      });

      await expect(
        repo.markVerified(record.id, verifiedAt, newExpiresAt),
      ).resolves.toBeNull();
    });

    it('markVerified returns null for expired, missing, and already-expired-at-verification rows', async () => {
      const expired = makeRecord({ expiresAt: now });
      const soon = makeRecord({
        sessionHash: 'b'.repeat(64),
        expiresAt: new Date(now.getTime() + 1_000),
      });
      await repo.insert(expired);
      await repo.insert(soon);

      await expect(
        repo.markVerified(expired.id, now, new Date(future.getTime())),
      ).resolves.toBeNull();
      await expect(repo.findById(expired.id)).resolves.toEqual(expired);

      await expect(
        repo.markVerified(soon.id, new Date(now.getTime() + 2_000), future),
      ).resolves.toBeNull();
      await expect(repo.findById(soon.id)).resolves.toEqual(soon);

      await expect(repo.markVerified(randomUUID(), now, future)).resolves.toBeNull();
    });

    it('deletePending removes only that session and origin pending row', async () => {
      const target = makeRecord();
      const sameSessionVerified = makeRecord({
        status: 'verified',
        verifiedAt: now,
      });
      const otherOriginPending = makeRecord({ origin: 'https://other.example' });
      const otherSessionPending = makeRecord({ sessionHash: 'b'.repeat(64) });
      for (const record of [
        target,
        sameSessionVerified,
        otherOriginPending,
        otherSessionPending,
      ]) {
        await repo.insert(record);
      }

      await repo.deletePending(target.sessionHash, target.origin);

      await expect(repo.findById(target.id)).resolves.toBeNull();
      await expect(repo.findById(sameSessionVerified.id)).resolves.toEqual(
        sameSessionVerified,
      );
      await expect(repo.findById(otherOriginPending.id)).resolves.toEqual(
        otherOriginPending,
      );
      await expect(repo.findById(otherSessionPending.id)).resolves.toEqual(
        otherSessionPending,
      );
    });

    it('deleteExpired removes only rows at or past expiry', async () => {
      const expiredPending = makeRecord({ expiresAt: now });
      const expiredVerified = makeRecord({
        sessionHash: 'b'.repeat(64),
        status: 'verified',
        verifiedAt: new Date(now.getTime() - 1_000),
        expiresAt: new Date(now.getTime() - 1),
      });
      const activePending = makeRecord({ sessionHash: 'c'.repeat(64) });
      const activeVerified = makeRecord({
        sessionHash: 'd'.repeat(64),
        status: 'verified',
        verifiedAt: now,
        expiresAt: new Date(now.getTime() + 1),
      });
      for (const record of [
        expiredPending,
        expiredVerified,
        activePending,
        activeVerified,
      ]) {
        await repo.insert(record);
      }

      await repo.deleteExpired(now);

      await expect(repo.findById(expiredPending.id)).resolves.toBeNull();
      await expect(repo.findById(expiredVerified.id)).resolves.toBeNull();
      await expect(repo.findById(activePending.id)).resolves.toEqual(activePending);
      await expect(repo.findById(activeVerified.id)).resolves.toEqual(activeVerified);
    });
  });

  describe('DrizzleRateLimitStore', () => {
    const windowStart = new Date('2026-12-24T10:00:00.000Z');
    const input = {
      keyHash: 'ip-hash',
      action: 'verification_create',
      windowStart,
      now: new Date('2026-12-24T10:05:00.000Z'),
    };

    it('increment twice for the same key returns 1 then 2 and separates buckets', async () => {
      await expect(rateLimitStore.increment(input)).resolves.toBe(1);
      await expect(rateLimitStore.increment(input)).resolves.toBe(2);
      await expect(
        rateLimitStore.increment({ ...input, action: 'verification_check_ip' }),
      ).resolves.toBe(1);
      await expect(
        rateLimitStore.increment({ ...input, keyHash: 'other-ip-hash' }),
      ).resolves.toBe(1);
      await expect(
        rateLimitStore.increment({
          ...input,
          windowStart: new Date(windowStart.getTime() + 3_600_000),
        }),
      ).resolves.toBe(1);
      await expect(rateLimitStore.increment(input)).resolves.toBe(3);
    });

    it('deleteOlderThan removes only windows strictly older than the cutoff', async () => {
      const cutoff = new Date('2026-12-24T12:00:00.000Z');
      const oldInput = {
        ...input,
        windowStart: new Date(cutoff.getTime() - 1_000),
      };
      const boundaryInput = {
        ...input,
        keyHash: 'boundary-hash',
        windowStart: cutoff,
      };
      const newInput = {
        ...input,
        keyHash: 'new-hash',
        windowStart: new Date(cutoff.getTime() + 1_000),
      };
      await rateLimitStore.increment(oldInput);
      await rateLimitStore.increment(boundaryInput);
      await rateLimitStore.increment(newInput);

      await rateLimitStore.deleteOlderThan(cutoff);

      await expect(rateLimitStore.increment(oldInput)).resolves.toBe(1);
      await expect(rateLimitStore.increment(boundaryInput)).resolves.toBe(2);
      await expect(rateLimitStore.increment(newInput)).resolves.toBe(2);
    });
  });
});
