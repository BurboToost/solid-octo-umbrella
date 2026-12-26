import { constantTimeEqual, hmacSha256, randomUUID } from '@/lib/security/crypto';
import {
  OriginValidationError,
  normalizeOrigin,
  type NormalizeOriginResult,
  type OriginErrorCode,
} from '@/lib/security/origin';
import {
  SafeFetchError,
  type SafeFetchErrorCode,
  type SafeFetcher,
  type SafeFetchResult,
} from '@/lib/security/safe-fetch';
import type { Semaphore } from '@/lib/security/semaphore';
import type { VerificationDto } from '@/lib/verification/api-types';
import type { VerificationFailureReason } from '@/lib/verification/messages';
import {
  VERIFY_FILE_PATH,
  deriveVerificationToken,
  renderVerificationFile,
  verifyFileMatches,
} from '@/lib/verification/token';
import {
  POLICIES,
  RATE_RECORD_RETENTION_MS,
  consumeRateLimit,
  type RateLimitStore,
} from '@/server/rate-limit/limiter';
import { hashSessionSecret, isPlausibleSessionSecret } from '@/server/session';
import type { VerificationRecord, VerificationRepository } from '@/server/verification/types';

export const PENDING_TTL_MS = 86_400_000;
export const VERIFIED_TTL_MS = 2_592_000_000;
export const CHECK_LEASE_MS = 30_000;
export const VERIFY_TIMEOUT_MS = 10_000;
export const VERIFY_CONNECT_TIMEOUT_MS = 5_000;
export const VERIFY_MAX_BYTES = 1024;
export const VERIFY_BUSY_WAIT_MS = 10_000;
export const VERIFY_SEMAPHORE_LIMIT = 2;

const BUSY_RETRY_AFTER_SECONDS = 5;

export interface CreateVerificationInput {
  url: string;
  sessionHash: string;
  ipHash: string;
  startOver?: boolean;
}

export type CreateVerificationResult =
  | {
      status: 'pending';
      record: VerificationRecord;
      fileContent: string;
      created: boolean;
    }
  | { status: 'verified'; record: VerificationRecord }
  | { status: 'invalid_url'; code: OriginErrorCode }
  | { status: 'rate_limited'; retryAfterSeconds: number };

export interface CheckVerificationInput {
  id: string;
  sessionHash: string;
  ipHash: string;
}

export type CheckVerificationResult =
  | { status: 'verified'; record: VerificationRecord }
  | { status: 'failed'; reason: VerificationFailureReason }
  | { status: 'not_found' }
  | { status: 'expired' }
  | { status: 'in_progress' }
  | { status: 'rate_limited'; retryAfterSeconds: number }
  | { status: 'busy'; retryAfterSeconds: number };

export interface GetForSessionInput {
  id: string;
  sessionSecret?: string;
}

export interface VerificationService {
  create(input: CreateVerificationInput): Promise<CreateVerificationResult>;
  check(input: CheckVerificationInput): Promise<CheckVerificationResult>;
  getForSession(input: GetForSessionInput): Promise<VerificationDto | null>;
}

export interface VerificationServiceDeps {
  repo: VerificationRepository;
  rateLimitStore: RateLimitStore;
  fetcher: SafeFetcher;
  semaphore: Semaphore;
  appSecret: string;
  now?: () => Date;
  newId?: () => string;
}

const CHALLENGE_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isValidChallengeId(id: string): boolean {
  return CHALLENGE_ID_PATTERN.test(id);
}

function isExpired(expiresAt: Date, now: Date): boolean {
  return expiresAt.getTime() <= now.getTime();
}

function failureReasonForFetchError(code: SafeFetchErrorCode): VerificationFailureReason {
  switch (code) {
    case 'blocked_address':
      return 'blocked_target';
    case 'tls_error':
      return 'tls_error';
    case 'timeout':
      return 'timeout';
    case 'dns_error':
    case 'network_error':
      return 'unreachable';
    case 'response_too_large':
      return 'file_too_large';
    default:
      return 'unreachable';
  }
}

export function createVerificationService(deps: VerificationServiceDeps): VerificationService {
  const {
    repo,
    rateLimitStore,
    fetcher,
    semaphore,
    appSecret,
    now = () => new Date(),
    newId = randomUUID,
  } = deps;

  function fileContentFor(id: string): string {
    return renderVerificationFile(deriveVerificationToken(appSecret, id));
  }

  async function create(input: CreateVerificationInput): Promise<CreateVerificationResult> {
    let normalized: NormalizeOriginResult;
    try {
      normalized = normalizeOrigin(input.url);
    } catch (error) {
      if (error instanceof OriginValidationError) {
        return { status: 'invalid_url', code: error.code };
      }
      throw error;
    }
    if (!normalized.ok) {
      return { status: 'invalid_url', code: normalized.code };
    }
    const origin = normalized.value.origin;
    const startOver = input.startOver ?? false;
    const currentTime = now();

    await repo.deleteExpired(currentTime);
    await rateLimitStore.deleteOlderThan(
      new Date(currentTime.getTime() - RATE_RECORD_RETENTION_MS),
    );

    if (!startOver) {
      const verified = await repo.findActiveVerified(
        input.sessionHash,
        origin,
        currentTime,
      );
      if (verified) {
        return { status: 'verified', record: verified };
      }
      const pending = await repo.findActivePending(input.sessionHash, origin, currentTime);
      if (pending) {
        return {
          status: 'pending',
          record: pending,
          fileContent: fileContentFor(pending.id),
          created: false,
        };
      }
    }

    const decision = await consumeRateLimit({
      store: rateLimitStore,
      policy: POLICIES.verificationCreatePerIpHour,
      keyHash: input.ipHash,
      action: 'verification_create',
      now: currentTime,
    });
    if (!decision.allowed) {
      return { status: 'rate_limited', retryAfterSeconds: decision.retryAfterSeconds };
    }

    if (startOver) {
      await repo.deletePending(input.sessionHash, origin);
    }

    const record: VerificationRecord = {
      id: newId(),
      origin,
      sessionHash: input.sessionHash,
      status: 'pending',
      createdAt: currentTime,
      expiresAt: new Date(currentTime.getTime() + PENDING_TTL_MS),
      verifiedAt: null,
      checkInFlightUntil: null,
    };
    await repo.insert(record);

    return {
      status: 'pending',
      record,
      fileContent: fileContentFor(record.id),
      created: true,
    };
  }

  async function check(input: CheckVerificationInput): Promise<CheckVerificationResult> {
    if (!isValidChallengeId(input.id)) {
      return { status: 'not_found' };
    }
    const currentTime = now();
    const record = await repo.findById(input.id);
    if (!record || !constantTimeEqual(record.sessionHash, input.sessionHash)) {
      return { status: 'not_found' };
    }
    if (isExpired(record.expiresAt, currentTime)) {
      return { status: 'expired' };
    }
    if (record.status === 'verified') {
      return { status: 'verified', record };
    }

    const leaseUntil = new Date(currentTime.getTime() + CHECK_LEASE_MS);
    const claimed = await repo.tryClaimCheck(input.id, currentTime, leaseUntil);
    if (!claimed) {
      return { status: 'in_progress' };
    }

    let release: (() => void) | null = null;
    try {
      const ipDecision = await consumeRateLimit({
        store: rateLimitStore,
        policy: POLICIES.verificationCheckPerIpHour,
        keyHash: input.ipHash,
        action: 'verification_check_ip',
        now: currentTime,
      });
      if (!ipDecision.allowed) {
        return {
          status: 'rate_limited',
          retryAfterSeconds: ipDecision.retryAfterSeconds,
        };
      }

      const challengeDecision = await consumeRateLimit({
        store: rateLimitStore,
        policy: POLICIES.verificationCheckPerChallengeHour,
        keyHash: hmacSha256(appSecret, `challenge:${input.id}`, 'hex'),
        action: 'verification_check_challenge',
        now: currentTime,
      });
      if (!challengeDecision.allowed) {
        return {
          status: 'rate_limited',
          retryAfterSeconds: challengeDecision.retryAfterSeconds,
        };
      }

      release = await semaphore.acquire(VERIFY_BUSY_WAIT_MS);
      if (!release) {
        return { status: 'busy', retryAfterSeconds: BUSY_RETRY_AFTER_SECONDS };
      }

      let fetched: SafeFetchResult;
      try {
        fetched = await fetcher(`${record.origin}${VERIFY_FILE_PATH}`, {
          maxBytes: VERIFY_MAX_BYTES,
          timeoutMs: VERIFY_TIMEOUT_MS,
          connectTimeoutMs: VERIFY_CONNECT_TIMEOUT_MS,
          redirect: 'manual',
          headers: { Accept: 'text/plain, */*;q=0.1' },
        });
      } catch (error) {
        if (error instanceof SafeFetchError) {
          return { status: 'failed', reason: failureReasonForFetchError(error.code) };
        }
        throw error;
      }

      if (fetched.status >= 300 && fetched.status <= 399) {
        return { status: 'failed', reason: 'redirected' };
      }
      if (fetched.status !== 200) {
        return { status: 'failed', reason: 'http_error' };
      }
      if (!verifyFileMatches(fetched.body, deriveVerificationToken(appSecret, input.id))) {
        return { status: 'failed', reason: 'content_mismatch' };
      }

      const completedAt = now();
      const verified = await repo.markVerified(
        input.id,
        completedAt,
        new Date(completedAt.getTime() + VERIFIED_TTL_MS),
      );
      if (!verified) {
        return { status: 'expired' };
      }
      return { status: 'verified', record: verified };
    } finally {
      if (release) {
        release();
      }
      await repo.releaseCheck(input.id, leaseUntil);
    }
  }

  async function getForSession(input: GetForSessionInput): Promise<VerificationDto | null> {
    if (!isPlausibleSessionSecret(input.sessionSecret)) {
      return null;
    }
    if (!isValidChallengeId(input.id)) {
      return null;
    }
    const record = await repo.findById(input.id);
    if (!record) {
      return null;
    }
    if (!constantTimeEqual(record.sessionHash, hashSessionSecret(input.sessionSecret))) {
      return null;
    }
    const currentTime = now();
    if (isExpired(record.expiresAt, currentTime)) {
      return null;
    }

    if (record.status === 'pending') {
      return {
        id: record.id,
        status: 'pending',
        origin: record.origin,
        filePath: VERIFY_FILE_PATH,
        fileContent: fileContentFor(record.id),
        expiresAt: record.expiresAt.toISOString(),
      };
    }

    return {
      id: record.id,
      status: 'verified',
      origin: record.origin,
      verifiedUntil: record.expiresAt.toISOString(),
    };
  }

  return { create, check, getForSession };
}
