import { afterEach, describe, expect, it, vi } from 'vitest';
import { hmacSha256 } from '@/lib/security/crypto';
import {
  SafeFetchError,
  type SafeFetchErrorCode,
  type SafeFetcher,
  type SafeFetchOptions,
  type SafeFetchResult,
} from '@/lib/security/safe-fetch';
import { Semaphore } from '@/lib/security/semaphore';
import type { VerificationFailureReason } from '@/lib/verification/messages';
import {
  VERIFY_FILE_PATH,
  deriveVerificationToken,
  renderVerificationFile,
} from '@/lib/verification/token';
import {
  RATE_RECORD_RETENTION_MS,
  type RateLimitIncrementInput,
  type RateLimitStore,
} from '@/server/rate-limit/limiter';
import { hashSessionSecret } from '@/server/session';
import {
  CHECK_LEASE_MS,
  PENDING_TTL_MS,
  VERIFY_BUSY_WAIT_MS,
  VERIFY_CONNECT_TIMEOUT_MS,
  VERIFY_MAX_BYTES,
  VERIFY_SEMAPHORE_LIMIT,
  VERIFY_TIMEOUT_MS,
  VERIFIED_TTL_MS,
  createVerificationService,
  type VerificationService,
} from '@/server/verification/service';
import type { VerificationRecord, VerificationRepository } from '@/server/verification/types';

const SECRET = 'test-secret-for-verification-service-tests';
const NOW = new Date('2026-12-24T10:00:00.000Z');
const IP_HASH = hmacSha256(SECRET, 'ip:203.0.113.9', 'hex');
const SESSION_SECRET = 'A'.repeat(43);
const OTHER_SESSION_SECRET = 'B'.repeat(43);
const SESSION_HASH = hashSessionSecret(SESSION_SECRET);
const PENDING_EXPIRES_AT = new Date(NOW.getTime() + PENDING_TTL_MS);
const VERIFIED_EXPIRES_AT = new Date(NOW.getTime() + VERIFIED_TTL_MS);
const CHALLENGE_KEY = (id: string) => hmacSha256(SECRET, `challenge:${id}`, 'hex');
const uuidFor = (n: number) =>
  `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

class InMemoryVerificationRepository implements VerificationRepository {
  private readonly records = new Map<string, VerificationRecord>();
  readonly deleteExpiredCalls: Date[] = [];
  readonly deletePendingCalls: Array<{ sessionHash: string; origin: string }> = [];
  readonly findByIdCalls: string[] = [];
  readonly insertCalls: VerificationRecord[] = [];
  readonly tryClaimCalls: Array<{ id: string; now: Date; leaseUntil: Date }> = [];
  readonly releaseCalls: Array<{ id: string; leaseUntil: Date }> = [];
  readonly markVerifiedCalls: Array<{ id: string; verifiedAt: Date; expiresAt: Date }> = [];

  get recordCount(): number {
    return this.records.size;
  }

  seed(record: VerificationRecord): void {
    this.records.set(record.id, this.clone(record));
  }

  async deleteExpired(now: Date): Promise<void> {
    this.deleteExpiredCalls.push(now);
    for (const [id, record] of this.records) {
      if (record.expiresAt.getTime() <= now.getTime()) {
        this.records.delete(id);
      }
    }
  }

  async deletePending(sessionHash: string, origin: string): Promise<void> {
    this.deletePendingCalls.push({ sessionHash, origin });
    for (const [id, record] of this.records) {
      if (
        record.sessionHash === sessionHash &&
        record.origin === origin &&
        record.status === 'pending'
      ) {
        this.records.delete(id);
      }
    }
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
    this.findByIdCalls.push(id);
    const record = this.records.get(id);
    return record ? this.clone(record) : null;
  }

  async insert(record: VerificationRecord): Promise<void> {
    this.insertCalls.push(this.clone(record));
    this.records.set(record.id, this.clone(record));
  }

  async tryClaimCheck(
    id: string,
    now: Date,
    leaseUntil: Date,
  ): Promise<VerificationRecord | null> {
    this.tryClaimCalls.push({ id, now, leaseUntil });
    const record = this.records.get(id);
    if (!record) {
      return null;
    }
    if (record.status !== 'pending') {
      return null;
    }
    if (record.expiresAt.getTime() <= now.getTime()) {
      return null;
    }
    if (
      record.checkInFlightUntil !== null &&
      record.checkInFlightUntil.getTime() > now.getTime()
    ) {
      return null;
    }
    record.checkInFlightUntil = new Date(leaseUntil);
    return this.clone(record);
  }

  async releaseCheck(id: string, leaseUntil: Date): Promise<void> {
    this.releaseCalls.push({ id, leaseUntil });
    const record = this.records.get(id);
    if (record && record.checkInFlightUntil?.getTime() === leaseUntil.getTime()) {
      record.checkInFlightUntil = null;
    }
  }

  async markVerified(
    id: string,
    verifiedAt: Date,
    expiresAt: Date,
  ): Promise<VerificationRecord | null> {
    this.markVerifiedCalls.push({ id, verifiedAt, expiresAt });
    const record = this.records.get(id);
    if (
      !record ||
      record.status !== 'pending' ||
      record.expiresAt.getTime() <= verifiedAt.getTime()
    ) {
      return null;
    }
    record.status = 'verified';
    record.verifiedAt = new Date(verifiedAt);
    record.expiresAt = new Date(expiresAt);
    record.checkInFlightUntil = null;
    return this.clone(record);
  }

  private findActive(
    sessionHash: string,
    origin: string,
    status: VerificationRecord['status'],
    now: Date,
  ): VerificationRecord | null {
    let newest: VerificationRecord | null = null;
    for (const record of this.records.values()) {
      if (record.sessionHash !== sessionHash || record.origin !== origin) {
        continue;
      }
      if (record.status !== status) {
        continue;
      }
      if (record.expiresAt.getTime() <= now.getTime()) {
        continue;
      }
      if (
        newest === null ||
        record.createdAt.getTime() >= newest.createdAt.getTime()
      ) {
        newest = record;
      }
    }
    return newest ? this.clone(newest) : null;
  }

  private clone(record: VerificationRecord): VerificationRecord {
    return {
      ...record,
      createdAt: new Date(record.createdAt),
      expiresAt: new Date(record.expiresAt),
      verifiedAt: record.verifiedAt ? new Date(record.verifiedAt) : null,
      checkInFlightUntil: record.checkInFlightUntil
        ? new Date(record.checkInFlightUntil)
        : null,
    };
  }
}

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

  countFor(action: string, keyHash: string): number {
    return this.increments.filter(
      (increment) => increment.action === action && increment.keyHash === keyHash,
    ).length;
  }
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function responseResult(
  status: number,
  body: Buffer | string = '',
  url = 'https://example.com/',
): SafeFetchResult {
  return {
    status,
    headers: {},
    body: Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8'),
    url,
    truncated: false,
  };
}

function successFor(id: string): SafeFetchResult {
  return responseResult(200, renderVerificationFile(deriveVerificationToken(SECRET, id)));
}

function setup(
  handler: (url: string, options: SafeFetchOptions) => Promise<SafeFetchResult>,
  options: { semaphore?: Semaphore; now?: () => Date } = {},
) {
  const repo = new InMemoryVerificationRepository();
  const rateLimitStore = new InMemoryRateLimitStore();
  const calls: Array<{ url: string; options: SafeFetchOptions }> = [];
  const fetcher: SafeFetcher = async (url, fetchOptions) => {
    calls.push({ url, options: fetchOptions });
    return handler(url, fetchOptions);
  };
  const semaphore = options.semaphore ?? new Semaphore(VERIFY_SEMAPHORE_LIMIT);
  const now = options.now ?? (() => NOW);
  let idCounter = 0;
  const newIdCalls: string[] = [];
  const newId = () => {
    idCounter += 1;
    const id = uuidFor(idCounter);
    newIdCalls.push(id);
    return id;
  };

  const service = createVerificationService({
    repo,
    rateLimitStore,
    fetcher,
    semaphore,
    appSecret: SECRET,
    now,
    newId,
  });

  return { service, repo, rateLimitStore, semaphore, calls, newIdCalls };
}

async function flushMicrotasks(iterations = 100): Promise<void> {
  for (let i = 0; i < iterations; i += 1) {
    await Promise.resolve();
  }
}

async function createPendingChallenge(
  service: VerificationService,
  input: {
    url?: string;
    sessionHash?: string;
    ipHash?: string;
    startOver?: boolean;
  } = {},
): Promise<{ record: VerificationRecord; fileContent: string }> {
  const result = await service.create({
    url: input.url ?? 'https://example.com',
    sessionHash: input.sessionHash ?? SESSION_HASH,
    ipHash: input.ipHash ?? IP_HASH,
    startOver: input.startOver ?? false,
  });
  if (result.status !== 'pending') {
    throw new Error(`Expected pending challenge, received ${result.status}`);
  }
  return { record: result.record, fileContent: result.fileContent };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('verification service constants', () => {
  it('uses the required TTLs, lease, fetch bounds, and concurrency values', () => {
    expect({
      PENDING_TTL_MS,
      VERIFIED_TTL_MS,
      CHECK_LEASE_MS,
      VERIFY_TIMEOUT_MS,
      VERIFY_CONNECT_TIMEOUT_MS,
      VERIFY_MAX_BYTES,
      VERIFY_BUSY_WAIT_MS,
      VERIFY_SEMAPHORE_LIMIT,
    }).toEqual({
      PENDING_TTL_MS: 86_400_000,
      VERIFIED_TTL_MS: 2_592_000_000,
      CHECK_LEASE_MS: 30_000,
      VERIFY_TIMEOUT_MS: 10_000,
      VERIFY_CONNECT_TIMEOUT_MS: 5_000,
      VERIFY_MAX_BYTES: 1024,
      VERIFY_BUSY_WAIT_MS: 10_000,
      VERIFY_SEMAPHORE_LIMIT: 2,
    });
  });
});

describe('create', () => {
  it('creates a pending challenge with normalized origin, cleanup calls, and derived file content', async () => {
    const { service, repo, rateLimitStore, newIdCalls } = setup(async () =>
      responseResult(500),
    );

    const created = await service.create({
      url: 'https://example.com/a?b=1',
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
      startOver: false,
    });

    const token = deriveVerificationToken(SECRET, uuidFor(1));
    const expectedRecord: VerificationRecord = {
      id: uuidFor(1),
      origin: 'https://example.com',
      sessionHash: SESSION_HASH,
      status: 'pending',
      createdAt: NOW,
      expiresAt: PENDING_EXPIRES_AT,
      verifiedAt: null,
      checkInFlightUntil: null,
    };

    expect(created).toEqual({
      status: 'pending',
      record: expectedRecord,
      fileContent: `site-scan-verify=${token}\n`,
      created: true,
    });
    expect(repo.insertCalls).toEqual([expectedRecord]);
    expect(repo.deleteExpiredCalls).toEqual([NOW]);
    expect(rateLimitStore.deleteCalls).toEqual([
      new Date(NOW.getTime() - RATE_RECORD_RETENTION_MS),
    ]);
    expect(rateLimitStore.increments).toEqual([
      {
        keyHash: IP_HASH,
        action: 'verification_create',
        windowStart: NOW,
        now: NOW,
      },
    ]);
    expect(newIdCalls).toEqual([uuidFor(1)]);
    await expect(repo.findById(uuidFor(1))).resolves.toEqual(expectedRecord);
  });

  it('returns the existing pending challenge without inserting or consuming create budget', async () => {
    const { service, repo, rateLimitStore, newIdCalls } = setup(async () =>
      responseResult(500),
    );
    const first = await createPendingChallenge(service);
    const incrementsAfterFirst = rateLimitStore.increments.length;

    const second = await service.create({
      url: 'https://example.com/different/path?x=1',
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
      startOver: false,
    });

    expect(second).toEqual({
      status: 'pending',
      record: first.record,
      fileContent: first.fileContent,
      created: false,
    });
    expect(repo.insertCalls).toHaveLength(1);
    expect(repo.deletePendingCalls).toHaveLength(0);
    expect(rateLimitStore.increments).toHaveLength(incrementsAfterFirst);
    expect(newIdCalls).toEqual([uuidFor(1)]);
  });

  it('replaces the pending challenge when startOver is true', async () => {
    const { service, repo, rateLimitStore, newIdCalls } = setup(async () =>
      responseResult(500),
    );
    const first = await createPendingChallenge(service);

    const second = await service.create({
      url: 'https://example.com/a?b=1',
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
      startOver: true,
    });

    const secondToken = deriveVerificationToken(SECRET, uuidFor(2));
    expect(second).toEqual({
      status: 'pending',
      record: {
        id: uuidFor(2),
        origin: 'https://example.com',
        sessionHash: SESSION_HASH,
        status: 'pending',
        createdAt: NOW,
        expiresAt: PENDING_EXPIRES_AT,
        verifiedAt: null,
        checkInFlightUntil: null,
      },
      fileContent: `site-scan-verify=${secondToken}\n`,
      created: true,
    });
    expect(second).not.toEqual(first);
    expect(repo.deletePendingCalls).toEqual([
      { sessionHash: SESSION_HASH, origin: 'https://example.com' },
    ]);
    expect(repo.insertCalls.map((record) => record.id)).toEqual([uuidFor(1), uuidFor(2)]);
    expect(rateLimitStore.increments).toHaveLength(2);
    expect(newIdCalls).toEqual([uuidFor(1), uuidFor(2)]);
    await expect(repo.findById(uuidFor(1))).resolves.toBeNull();
    await expect(repo.findById(uuidFor(2))).resolves.toMatchObject({ id: uuidFor(2) });
  });

  it('returns an active verified record without inserting or consuming create budget', async () => {
    const { service, repo, rateLimitStore, newIdCalls } = setup(async () =>
      responseResult(500),
    );
    const verified: VerificationRecord = {
      id: uuidFor(101),
      origin: 'https://example.com',
      sessionHash: SESSION_HASH,
      status: 'verified',
      createdAt: new Date(NOW.getTime() - 1_000),
      expiresAt: VERIFIED_EXPIRES_AT,
      verifiedAt: new Date(NOW.getTime() - 1_000),
      checkInFlightUntil: null,
    };
    const pending: VerificationRecord = {
      ...verified,
      id: uuidFor(102),
      status: 'pending',
      verifiedAt: null,
    };
    repo.seed(verified);
    repo.seed(pending);

    const result = await service.create({
      url: 'https://example.com/',
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
      startOver: false,
    });

    expect(result).toEqual({ status: 'verified', record: verified });
    expect(repo.insertCalls).toHaveLength(0);
    expect(repo.deletePendingCalls).toHaveLength(0);
    expect(rateLimitStore.increments).toHaveLength(0);
    expect(newIdCalls).toHaveLength(0);
  });

  it('returns invalid_url codes without touching storage', async () => {
    const invalidCases: Array<[string, string]> = [
      ['', 'empty_input'],
      ['not a valid url', 'invalid_url'],
      ['ftp://example.com', 'unsupported_scheme'],
      ['https://user:pass@example.com', 'credentials_not_allowed'],
      ['https://example.com:8443', 'non_standard_port'],
      ['http://127.0.0.1', 'blocked_host'],
      ['http://localhost', 'blocked_host'],
    ];

    for (const [url, code] of invalidCases) {
      const { service, repo, rateLimitStore, newIdCalls } = setup(async () =>
        responseResult(500),
      );
      await expect(
        service.create({
          url,
          sessionHash: SESSION_HASH,
          ipHash: IP_HASH,
          startOver: false,
        }),
      ).resolves.toEqual({ status: 'invalid_url', code });
      expect(repo.deleteExpiredCalls).toHaveLength(0);
      expect(repo.insertCalls).toHaveLength(0);
      expect(repo.recordCount).toBe(0);
      expect(rateLimitStore.deleteCalls).toHaveLength(0);
      expect(rateLimitStore.increments).toHaveLength(0);
      expect(newIdCalls).toHaveLength(0);
    }
  });

  it('allows 10 new challenges per IP per hour, rate limits the 11th, and inserts nothing on denial', async () => {
    const { service, repo, rateLimitStore, newIdCalls } = setup(async () =>
      responseResult(500),
    );

    for (let i = 1; i <= 10; i += 1) {
      await expect(
        service.create({
          url: `https://site-${i}.example`,
          sessionHash: SESSION_HASH,
          ipHash: IP_HASH,
          startOver: false,
        }),
      ).resolves.toMatchObject({ status: 'pending', created: true });
    }

    expect(repo.recordCount).toBe(10);
    expect(repo.insertCalls).toHaveLength(10);

    const eleventh = await service.create({
      url: 'https://site-11.example',
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
      startOver: false,
    });

    expect(eleventh).toEqual({ status: 'rate_limited', retryAfterSeconds: 3600 });
    expect(repo.recordCount).toBe(10);
    expect(repo.insertCalls).toHaveLength(10);
    expect(newIdCalls).toHaveLength(10);
    expect(rateLimitStore.countFor('verification_create', IP_HASH)).toBe(11);
    expect(
      rateLimitStore.increments.every(
        (increment) =>
          increment.action === 'verification_create' && increment.keyHash === IP_HASH,
      ),
    ).toBe(true);
    await expect(repo.findById(uuidFor(11))).resolves.toBeNull();
  });
});

describe('check', () => {
  it('returns not_found for a missing challenge or wrong session without fetching or consuming budget', async () => {
    const { service, repo, rateLimitStore, calls } = setup(async () => successFor(uuidFor(1)));

    await expect(
      service.check({ id: uuidFor(900), sessionHash: SESSION_HASH, ipHash: IP_HASH }),
    ).resolves.toEqual({ status: 'not_found' });
    expect(repo.tryClaimCalls).toHaveLength(0);
    expect(rateLimitStore.increments).toHaveLength(0);

    const pending = await createPendingChallenge(service);
    const incrementsAfterCreate = rateLimitStore.increments.length;

    await expect(
      service.check({
        id: pending.record.id,
        sessionHash: hashSessionSecret('wrong'),
        ipHash: IP_HASH,
      }),
    ).resolves.toEqual({ status: 'not_found' });

    expect(calls).toHaveLength(0);
    expect(repo.tryClaimCalls).toHaveLength(0);
    expect(repo.releaseCalls).toHaveLength(0);
    expect(rateLimitStore.increments).toHaveLength(incrementsAfterCreate);
    await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
      status: 'pending',
      checkInFlightUntil: null,
    });
  });

  it('returns not_found for malformed challenge ids without touching the repository, limits, or fetcher', async () => {
    const { service, repo, rateLimitStore, calls } = setup(async () =>
      responseResult(500),
    );
    const malformedIds = [
      'not-a-uuid',
      'abc',
      '00000000000040008000000000000001',
      '00000000-0000-4000-8000-00000000000g',
      '00000000-0000-4000-8000-000000000001-extra',
    ];

    for (const id of malformedIds) {
      await expect(
        service.check({ id, sessionHash: SESSION_HASH, ipHash: IP_HASH }),
      ).resolves.toEqual({ status: 'not_found' });
    }

    expect(repo.findByIdCalls).toHaveLength(0);
    expect(repo.tryClaimCalls).toHaveLength(0);
    expect(repo.releaseCalls).toHaveLength(0);
    expect(rateLimitStore.increments).toHaveLength(0);
    expect(calls).toHaveLength(0);
  });

  const fetchErrorCases: Array<[SafeFetchErrorCode, VerificationFailureReason]> = [
    ['response_too_large', 'file_too_large'],
    ['blocked_address', 'blocked_target'],
    ['tls_error', 'tls_error'],
    ['timeout', 'timeout'],
    ['dns_error', 'unreachable'],
    ['network_error', 'unreachable'],
    ['invalid_url', 'unreachable'],
    ['too_many_redirects', 'unreachable'],
    ['cross_origin_redirect', 'unreachable'],
  ];

  it.each(fetchErrorCases)(
    'maps SafeFetchError(%s) to failed/%s without leaking details and counts the failure',
    async (code, reason) => {
      const { service, repo, rateLimitStore, calls } = setup(async () => {
        throw new SafeFetchError(code);
      });
      const pending = await createPendingChallenge(service);

      const result = await service.check({
        id: pending.record.id,
        sessionHash: SESSION_HASH,
        ipHash: IP_HASH,
      });

      expect(result).toEqual({ status: 'failed', reason });
      expect(Object.keys(result).sort()).toEqual(['reason', 'status']);
      expect(JSON.stringify(result)).not.toContain(pending.fileContent.trim());
      expect(JSON.stringify(result)).not.toContain('site-scan-verify');
      expect(calls).toHaveLength(1);
      expect(calls[0].url).toBe(`https://example.com${VERIFY_FILE_PATH}`);
      expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(1);
      expect(
        rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
      ).toBe(1);
      expect(repo.markVerifiedCalls).toHaveLength(0);
      expect(repo.releaseCalls).toEqual([
        { id: uuidFor(1), leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
      ]);
      await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
        status: 'pending',
        checkInFlightUntil: null,
      });
    },
  );

  it.each([
    [300, 'redirected'],
    [302, 'redirected'],
    [399, 'redirected'],
    [201, 'http_error'],
    [204, 'http_error'],
    [404, 'http_error'],
    [500, 'http_error'],
  ] as Array<[number, VerificationFailureReason]>)(
    'maps HTTP %i to failed/%s without echoing the response body',
    async (status, reason) => {
      const marker = `hostile-body-${status}`;
      const { service, repo, rateLimitStore, calls } = setup(async () =>
        responseResult(status, `<html>${marker}</html>`),
      );
      await createPendingChallenge(service);

      const result = await service.check({
        id: uuidFor(1),
        sessionHash: SESSION_HASH,
        ipHash: IP_HASH,
      });

      expect(result).toEqual({ status: 'failed', reason });
      expect(JSON.stringify(result)).not.toContain(marker);
      expect(JSON.stringify(result)).not.toContain('site-scan-verify');
      expect(calls).toHaveLength(1);
      expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(1);
      expect(
        rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
      ).toBe(1);
      await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
        status: 'pending',
        checkInFlightUntil: null,
      });
      expect(repo.markVerifiedCalls).toHaveLength(0);
      expect(repo.releaseCalls).toEqual([
        { id: uuidFor(1), leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
      ]);
    },
  );

  it('rejects 200 responses whose body does not exactly match the verification file', async () => {
    const token = deriveVerificationToken(SECRET, uuidFor(1));
    const bodyFactories: Array<() => string> = [
      () => 'site-scan-verify=wrong',
      () => '',
      () => `<html><body>site-scan-verify=${token}</body></html>`,
      () => `site-scan-verify=${token}\n<script>alert(1)</script>`,
      () => `site-scan-verify=${token}\nsite-scan-verify=${token}`,
      () => `extra line\nsite-scan-verify=${token}`,
      () => `site-scan-verify=${token.replace(/.$/, (c) => (c === 'A' ? 'B' : 'A'))}`,
    ];

    for (const makeBody of bodyFactories) {
      const { service, repo, rateLimitStore, calls } = setup(async () =>
        responseResult(200, makeBody()),
      );
      await createPendingChallenge(service);

      const result = await service.check({
        id: uuidFor(1),
        sessionHash: SESSION_HASH,
        ipHash: IP_HASH,
      });

      expect(result).toEqual({ status: 'failed', reason: 'content_mismatch' });
      expect(JSON.stringify(result)).not.toContain(token);
      expect(JSON.stringify(result)).not.toContain('site-scan-verify');
      expect(calls).toHaveLength(1);
      expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(1);
      expect(
        rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
      ).toBe(1);
      expect(repo.markVerifiedCalls).toHaveLength(0);
      expect(repo.releaseCalls).toEqual([
        { id: uuidFor(1), leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
      ]);
      await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
        status: 'pending',
        checkInFlightUntil: null,
      });
    }
  });

  it('verifies a trimmed matching body with bounded fetch options and is idempotent afterwards', async () => {
    const token = deriveVerificationToken(SECRET, uuidFor(1));
    const { service, repo, rateLimitStore, calls } = setup(async () =>
      responseResult(200, `  site-scan-verify=${token}\r\n`),
    );
    const pending = await createPendingChallenge(service);
    expect(pending.fileContent).toBe(`site-scan-verify=${token}\n`);

    const result = await service.check({
      id: uuidFor(1),
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
    });

    const verifiedRecord: VerificationRecord = {
      ...pending.record,
      status: 'verified',
      verifiedAt: NOW,
      expiresAt: VERIFIED_EXPIRES_AT,
      checkInFlightUntil: null,
    };
    expect(result).toEqual({ status: 'verified', record: verifiedRecord });
    expect(verifiedRecord.expiresAt.toISOString()).toBe('2027-01-23T10:00:00.000Z');
    expect(calls).toEqual([
      {
        url: `https://example.com${VERIFY_FILE_PATH}`,
        options: {
          maxBytes: 1024,
          timeoutMs: 10000,
          connectTimeoutMs: 5000,
          redirect: 'manual',
          headers: { Accept: 'text/plain, */*;q=0.1' },
        },
      },
    ]);
    expect(repo.tryClaimCalls).toEqual([
      { id: uuidFor(1), now: NOW, leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
    ]);
    expect(repo.markVerifiedCalls).toEqual([
      {
        id: uuidFor(1),
        verifiedAt: NOW,
        expiresAt: VERIFIED_EXPIRES_AT,
      },
    ]);
    expect(repo.releaseCalls).toEqual([
      { id: uuidFor(1), leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
    ]);
    await expect(repo.findById(uuidFor(1))).resolves.toEqual(verifiedRecord);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(1);
    expect(
      rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
    ).toBe(1);

    const incrementsBeforeSecondCheck = rateLimitStore.increments.length;
    const second = await service.check({
      id: uuidFor(1),
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
    });
    expect(second).toEqual({ status: 'verified', record: verifiedRecord });
    expect(calls).toHaveLength(1);
    expect(repo.tryClaimCalls).toHaveLength(1);
    expect(rateLimitStore.increments).toHaveLength(incrementsBeforeSecondCheck);
  });

  it('rethrows non-SafeFetchError failures after releasing the lease and semaphore slot', async () => {
    const { service, repo, semaphore, calls } = setup(async () => {
      throw new Error('unexpected fetch failure');
    });
    await createPendingChallenge(service);

    await expect(
      service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH }),
    ).rejects.toThrow('unexpected fetch failure');

    expect(calls).toHaveLength(1);
    expect(repo.releaseCalls).toEqual([
      { id: uuidFor(1), leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
    ]);
    await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
      status: 'pending',
      checkInFlightUntil: null,
    });

    const slotOne = await semaphore.acquire(0);
    const slotTwo = await semaphore.acquire(0);
    expect(slotOne).toBeTypeOf('function');
    expect(slotTwo).toBeTypeOf('function');
    slotOne?.();
    slotTwo?.();
  });

  it('returns expired for expired pending or verified records without fetching, claiming, or charging limits', async () => {
    for (const status of ['pending', 'verified'] as const) {
      const { service, repo, rateLimitStore, calls } = setup(async () =>
        successFor(uuidFor(201)),
      );
      const record: VerificationRecord = {
        id: uuidFor(201),
        origin: 'https://example.com',
        sessionHash: SESSION_HASH,
        status,
        createdAt: new Date(NOW.getTime() - 2 * PENDING_TTL_MS),
        expiresAt: NOW,
        verifiedAt: status === 'verified' ? new Date(NOW.getTime() - PENDING_TTL_MS) : null,
        checkInFlightUntil: null,
      };
      repo.seed(record);

      await expect(
        service.check({ id: uuidFor(201), sessionHash: SESSION_HASH, ipHash: IP_HASH }),
      ).resolves.toEqual({ status: 'expired' });

      expect(calls).toHaveLength(0);
      expect(repo.tryClaimCalls).toHaveLength(0);
      expect(repo.releaseCalls).toHaveLength(0);
      expect(rateLimitStore.increments).toHaveLength(0);
      await expect(repo.findById(uuidFor(201))).resolves.toEqual(record);
    }
  });

  it('returns in_progress for a concurrent check and resolves the first check to verified', async () => {
    const gate = deferred<SafeFetchResult>();
    const { service, repo, rateLimitStore, calls } = setup(async () => gate.promise);
    const pending = await createPendingChallenge(service);

    const first = service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH });
    await flushMicrotasks();
    expect(calls).toHaveLength(1);
    expect(repo.tryClaimCalls).toEqual([
      { id: uuidFor(1), now: NOW, leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
    ]);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(1);
    expect(
      rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
    ).toBe(1);

    const second = await service.check({
      id: uuidFor(1),
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
    });
    expect(second).toEqual({ status: 'in_progress' });
    expect(calls).toHaveLength(1);
    expect(repo.tryClaimCalls).toHaveLength(2);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(1);
    expect(
      rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
    ).toBe(1);

    gate.resolve(successFor(uuidFor(1)));
    const firstResult = await first;
    const verifiedRecord: VerificationRecord = {
      ...pending.record,
      status: 'verified',
      verifiedAt: NOW,
      expiresAt: VERIFIED_EXPIRES_AT,
      checkInFlightUntil: null,
    };
    expect(firstResult).toEqual({ status: 'verified', record: verifiedRecord });
    expect(calls).toHaveLength(1);
    expect(repo.releaseCalls).toEqual([
      { id: uuidFor(1), leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
    ]);

    await expect(
      service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH }),
    ).resolves.toEqual({ status: 'verified', record: verifiedRecord });
    expect(calls).toHaveLength(1);
  });

  it('returns expired when the row is removed before markVerified can complete', async () => {
    const gate = deferred<SafeFetchResult>();
    const { service, repo, semaphore, calls } = setup(async () => gate.promise);
    await createPendingChallenge(service);

    const running = service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH });
    await flushMicrotasks();
    expect(calls).toHaveLength(1);

    await repo.deleteExpired(new Date(PENDING_EXPIRES_AT.getTime() + 1));
    gate.resolve(successFor(uuidFor(1)));

    await expect(running).resolves.toEqual({ status: 'expired' });
    expect(repo.markVerifiedCalls).toHaveLength(1);
    expect(repo.releaseCalls).toEqual([
      { id: uuidFor(1), leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
    ]);
    await expect(repo.findById(uuidFor(1))).resolves.toBeNull();

    const slotOne = await semaphore.acquire(0);
    const slotTwo = await semaphore.acquire(0);
    expect(slotOne && slotTwo).toBeTruthy();
    slotOne?.();
    slotTwo?.();
  });

  it('returns expired when the challenge expires while the fetch is in flight', async () => {
    let clock = NOW;
    const gate = deferred<SafeFetchResult>();
    const { service, repo, calls } = setup(async () => gate.promise, {
      now: () => clock,
    });
    const record: VerificationRecord = {
      id: uuidFor(401),
      origin: 'https://example.com',
      sessionHash: SESSION_HASH,
      status: 'pending',
      createdAt: NOW,
      expiresAt: new Date(NOW.getTime() + 1_000),
      verifiedAt: null,
      checkInFlightUntil: null,
    };
    repo.seed(record);

    const running = service.check({
      id: record.id,
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
    });
    await flushMicrotasks();
    expect(calls).toHaveLength(1);
    expect(repo.tryClaimCalls).toEqual([
      {
        id: record.id,
        now: NOW,
        leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS),
      },
    ]);

    clock = new Date(NOW.getTime() + 2_000);
    gate.resolve(successFor(record.id));

    await expect(running).resolves.toEqual({ status: 'expired' });
    expect(calls).toHaveLength(1);
    expect(repo.markVerifiedCalls).toEqual([
      {
        id: record.id,
        verifiedAt: new Date(NOW.getTime() + 2_000),
        expiresAt: new Date(NOW.getTime() + 2_000 + VERIFIED_TTL_MS),
      },
    ]);
    await expect(repo.findById(record.id)).resolves.toEqual(record);
    expect(repo.releaseCalls).toEqual([
      {
        id: record.id,
        leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS),
      },
    ]);
  });

  it('keeps the lease for the worst-case hold beyond the old 15s window', async () => {
    let clock = NOW;
    const gate = deferred<SafeFetchResult>();
    const { service, repo, rateLimitStore, calls } = setup(async () => gate.promise, {
      now: () => clock,
    });
    await createPendingChallenge(service);
    const leaseUntil = new Date(NOW.getTime() + CHECK_LEASE_MS);

    const first = service.check({
      id: uuidFor(1),
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
    });
    await flushMicrotasks();
    expect(calls).toHaveLength(1);
    expect(repo.tryClaimCalls).toEqual([
      { id: uuidFor(1), now: NOW, leaseUntil },
    ]);

    clock = new Date(NOW.getTime() + 20_000);
    await expect(
      service.check({
        id: uuidFor(1),
        sessionHash: SESSION_HASH,
        ipHash: IP_HASH,
      }),
    ).resolves.toEqual({ status: 'in_progress' });
    expect(calls).toHaveLength(1);
    expect(repo.tryClaimCalls).toHaveLength(2);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(1);
    expect(
      rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
    ).toBe(1);

    gate.resolve(successFor(uuidFor(1)));
    await expect(first).resolves.toMatchObject({
      status: 'verified',
      record: {
        id: uuidFor(1),
        status: 'verified',
        verifiedAt: new Date(NOW.getTime() + 20_000),
        expiresAt: new Date(NOW.getTime() + 20_000 + VERIFIED_TTL_MS),
        checkInFlightUntil: null,
      },
    });
    expect(calls).toHaveLength(1);
    await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
      status: 'verified',
      checkInFlightUntil: null,
    });
  });

  it('does not release a newer lease when a stale check finishes after its lease expired', async () => {
    let clock = NOW;
    const gates: Deferred<SafeFetchResult>[] = [];
    const { service, repo, rateLimitStore, calls } = setup(
      async () => {
        const gate = deferred<SafeFetchResult>();
        gates.push(gate);
        return gate.promise;
      },
      { now: () => clock },
    );
    await createPendingChallenge(service);
    const firstLease = new Date(NOW.getTime() + CHECK_LEASE_MS);

    const first = service.check({
      id: uuidFor(1),
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
    });
    await flushMicrotasks();
    expect(calls).toHaveLength(1);
    expect(gates).toHaveLength(1);

    clock = new Date(NOW.getTime() + CHECK_LEASE_MS + 1);
    const secondLease = new Date(clock.getTime() + CHECK_LEASE_MS);
    const second = service.check({
      id: uuidFor(1),
      sessionHash: SESSION_HASH,
      ipHash: IP_HASH,
    });
    await flushMicrotasks();
    expect(calls).toHaveLength(2);
    expect(gates).toHaveLength(2);
    expect(repo.tryClaimCalls).toEqual([
      { id: uuidFor(1), now: NOW, leaseUntil: firstLease },
      { id: uuidFor(1), now: clock, leaseUntil: secondLease },
    ]);

    gates[0].reject(new SafeFetchError('network_error'));
    await expect(first).resolves.toEqual({ status: 'failed', reason: 'unreachable' });
    await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
      status: 'pending',
      checkInFlightUntil: secondLease,
    });

    await expect(
      service.check({
        id: uuidFor(1),
        sessionHash: SESSION_HASH,
        ipHash: IP_HASH,
      }),
    ).resolves.toEqual({ status: 'in_progress' });
    expect(calls).toHaveLength(2);
    expect(gates).toHaveLength(2);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(2);
    expect(
      rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
    ).toBe(2);

    gates[1].resolve(successFor(uuidFor(1)));
    await expect(second).resolves.toMatchObject({
      status: 'verified',
      record: { id: uuidFor(1), status: 'verified', checkInFlightUntil: null },
    });
    expect(repo.releaseCalls).toEqual([
      { id: uuidFor(1), leaseUntil: firstLease },
      { id: uuidFor(1), leaseUntil: secondLease },
    ]);
    await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
      status: 'verified',
      checkInFlightUntil: null,
    });
  });

  it('allows 10 failed checks per challenge per hour and rate limits the 11th with Retry-After 3600', async () => {
    const { service, repo, rateLimitStore, calls } = setup(async () =>
      responseResult(404),
    );
    await createPendingChallenge(service);

    for (let attempt = 1; attempt <= 10; attempt += 1) {
      await expect(
        service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH }),
      ).resolves.toEqual({ status: 'failed', reason: 'http_error' });
    }

    expect(calls).toHaveLength(10);
    expect(rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1)))).toBe(
      10,
    );

    await expect(
      service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH }),
    ).resolves.toEqual({ status: 'rate_limited', retryAfterSeconds: 3600 });

    expect(calls).toHaveLength(10);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(11);
    expect(rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1)))).toBe(
      11,
    );
    expect(
      rateLimitStore.increments
        .filter((increment) => increment.action === 'verification_check_challenge')
        .every((increment) => increment.keyHash === CHALLENGE_KEY(uuidFor(1))),
    ).toBe(true);
    expect(
      rateLimitStore.increments
        .filter((increment) => increment.action === 'verification_check_ip')
        .every((increment) => increment.keyHash === IP_HASH),
    ).toBe(true);
    expect(repo.releaseCalls).toHaveLength(11);
    await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
      status: 'pending',
      checkInFlightUntil: null,
    });
  });

  it('allows 30 failed checks per IP per hour across challenges and rate limits the 31st on the IP policy', async () => {
    const { service, repo, rateLimitStore, calls } = setup(async () =>
      responseResult(404),
    );
    await createPendingChallenge(service, { url: 'https://one.example' });
    await createPendingChallenge(service, { url: 'https://two.example' });
    await createPendingChallenge(service, { url: 'https://three.example' });

    for (const id of [uuidFor(1), uuidFor(2), uuidFor(3)]) {
      for (let attempt = 1; attempt <= 10; attempt += 1) {
        await expect(
          service.check({ id, sessionHash: SESSION_HASH, ipHash: IP_HASH }),
        ).resolves.toEqual({ status: 'failed', reason: 'http_error' });
      }
    }

    expect(calls).toHaveLength(30);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(30);
    expect(rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1)))).toBe(
      10,
    );

    await expect(
      service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH }),
    ).resolves.toEqual({ status: 'rate_limited', retryAfterSeconds: 3600 });

    expect(calls).toHaveLength(30);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(31);
    // The IP limit short-circuits before the challenge bucket is touched.
    expect(rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1)))).toBe(
      10,
    );
    expect(repo.releaseCalls).toHaveLength(31);
    await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
      status: 'pending',
      checkInFlightUntil: null,
    });
  });

  it('returns busy with retryAfterSeconds 5 after the semaphore wait times out and releases its lease', async () => {
    const { service, repo, rateLimitStore, semaphore, calls } = setup(async () =>
      successFor(uuidFor(1)),
    );
    await createPendingChallenge(service);
    const holdOne = await semaphore.acquire(0);
    const holdTwo = await semaphore.acquire(0);
    expect(holdOne).toBeTypeOf('function');
    expect(holdTwo).toBeTypeOf('function');

    vi.useFakeTimers();
    try {
      const checking = service.check({
        id: uuidFor(1),
        sessionHash: SESSION_HASH,
        ipHash: IP_HASH,
      });
      await flushMicrotasks();
      await vi.advanceTimersByTimeAsync(VERIFY_BUSY_WAIT_MS);
      await expect(checking).resolves.toEqual({ status: 'busy', retryAfterSeconds: 5 });
    } finally {
      vi.useRealTimers();
      holdOne?.();
      holdTwo?.();
    }

    expect(calls).toHaveLength(0);
    expect(repo.tryClaimCalls).toHaveLength(1);
    expect(repo.releaseCalls).toEqual([
      { id: uuidFor(1), leaseUntil: new Date(NOW.getTime() + CHECK_LEASE_MS) },
    ]);
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(1);
    expect(
      rateLimitStore.countFor('verification_check_challenge', CHALLENGE_KEY(uuidFor(1))),
    ).toBe(1);
    await expect(repo.findById(uuidFor(1))).resolves.toMatchObject({
      status: 'pending',
      checkInFlightUntil: null,
    });
  });

  it('limits verification fetches to two globally with a shared Semaphore(2)', async () => {
    const gates = new Map<string, Deferred<SafeFetchResult>>();
    const { service, repo, rateLimitStore, semaphore, calls } = setup(async (url) => {
      const gate = deferred<SafeFetchResult>();
      gates.set(url, gate);
      return gate.promise;
    });
    await createPendingChallenge(service, { url: 'https://one.example' });
    await createPendingChallenge(service, { url: 'https://two.example' });
    await createPendingChallenge(service, { url: 'https://three.example' });

    const urlForId: Record<string, string> = {
      [uuidFor(1)]: `https://one.example${VERIFY_FILE_PATH}`,
      [uuidFor(2)]: `https://two.example${VERIFY_FILE_PATH}`,
      [uuidFor(3)]: `https://three.example${VERIFY_FILE_PATH}`,
    };
    const idForUrl = new Map(Object.entries(urlForId).map(([id, url]) => [url, id]));

    const first = service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH });
    const second = service.check({ id: uuidFor(2), sessionHash: SESSION_HASH, ipHash: IP_HASH });
    const third = service.check({ id: uuidFor(3), sessionHash: SESSION_HASH, ipHash: IP_HASH });
    await flushMicrotasks();

    expect(calls).toHaveLength(2);
    expect([...gates.keys()].sort()).toEqual([urlForId[uuidFor(1)], urlForId[uuidFor(2)]].sort());
    // All three checks consumed both rate-limit buckets before waiting on the semaphore.
    expect(rateLimitStore.countFor('verification_check_ip', IP_HASH)).toBe(3);
    expect(
      rateLimitStore.increments.filter(
        (increment) => increment.action === 'verification_check_challenge',
      ),
    ).toHaveLength(3);

    const resolveGate = (url: string) => {
      const gate = gates.get(url);
      const id = idForUrl.get(url);
      if (!gate || !id) {
        throw new Error(`Missing deferred gate for ${url}`);
      }
      gate.resolve(successFor(id));
    };

    resolveGate(urlForId[uuidFor(1)]);
    await expect(first).resolves.toMatchObject({ status: 'verified' });
    await flushMicrotasks();
    expect(calls).toHaveLength(3);
    expect(gates.has(urlForId[uuidFor(3)])).toBe(true);
    expect(calls.map((call) => call.url)).toContain(urlForId[uuidFor(3)]);

    resolveGate(urlForId[uuidFor(2)]);
    resolveGate(urlForId[uuidFor(3)]);
    await expect(second).resolves.toMatchObject({ status: 'verified' });
    await expect(third).resolves.toMatchObject({ status: 'verified' });

    expect(calls.map((call) => call.url).sort()).toEqual(Object.values(urlForId).sort());
    for (const id of [uuidFor(1), uuidFor(2), uuidFor(3)]) {
      await expect(repo.findById(id)).resolves.toMatchObject({
        status: 'verified',
        checkInFlightUntil: null,
      });
    }
    expect(repo.releaseCalls.map((call) => call.id).sort()).toEqual(
      [uuidFor(1), uuidFor(2), uuidFor(3)].sort(),
    );

    const slotOne = await semaphore.acquire(0);
    const slotTwo = await semaphore.acquire(0);
    expect(slotOne && slotTwo).toBeTruthy();
    slotOne?.();
    slotTwo?.();
  });
});

describe('getForSession', () => {
  it('returns the pending DTO with derived file content for the owning session', async () => {
    const { service, rateLimitStore, calls } = setup(async () => responseResult(500));
    await createPendingChallenge(service);
    const incrementsBeforeLookup = rateLimitStore.increments.length;

    const result = await service.getForSession({
      id: uuidFor(1),
      sessionSecret: SESSION_SECRET,
    });

    expect(result).toEqual({
      id: uuidFor(1),
      status: 'pending',
      origin: 'https://example.com',
      filePath: '/.well-known/site-scan-verify.txt',
      fileContent: `site-scan-verify=${deriveVerificationToken(SECRET, uuidFor(1))}\n`,
      expiresAt: '2026-12-25T10:00:00.000Z',
    });
    expect(calls).toHaveLength(0);
    expect(rateLimitStore.increments).toHaveLength(incrementsBeforeLookup);
  });

  it('returns the verified DTO with verifiedUntil after a successful check', async () => {
    const { service, calls } = setup(async () => successFor(uuidFor(1)));
    await createPendingChallenge(service);
    await service.check({ id: uuidFor(1), sessionHash: SESSION_HASH, ipHash: IP_HASH });

    const result = await service.getForSession({
      id: uuidFor(1),
      sessionSecret: SESSION_SECRET,
    });

    expect(result).toEqual({
      id: uuidFor(1),
      status: 'verified',
      origin: 'https://example.com',
      verifiedUntil: '2027-01-23T10:00:00.000Z',
    });
    expect(calls).toHaveLength(1);
  });

  it('returns null for wrong or missing sessions, copied public tokens, malformed secrets, and expired rows', async () => {
    const { service, repo, calls, rateLimitStore } = setup(async () => responseResult(500));
    await createPendingChallenge(service);

    await expect(
      service.getForSession({ id: uuidFor(1), sessionSecret: OTHER_SESSION_SECRET }),
    ).resolves.toBeNull();
    await expect(
      service.getForSession({ id: uuidFor(1), sessionSecret: deriveVerificationToken(SECRET, uuidFor(1)) }),
    ).resolves.toBeNull();
    await expect(
      service.getForSession({ id: uuidFor(901), sessionSecret: SESSION_SECRET }),
    ).resolves.toBeNull();

    const findByIdCallsBeforeMalformed = repo.findByIdCalls.length;
    for (const malformed of ['', 'short', 'A'.repeat(42), 'A'.repeat(44), '!'.repeat(43)]) {
      await expect(
        service.getForSession({ id: uuidFor(1), sessionSecret: malformed }),
      ).resolves.toBeNull();
    }
    await expect(service.getForSession({ id: uuidFor(1) })).resolves.toBeNull();
    expect(repo.findByIdCalls).toHaveLength(findByIdCallsBeforeMalformed);

    const expiredPending: VerificationRecord = {
      id: uuidFor(301),
      origin: 'https://example.com',
      sessionHash: SESSION_HASH,
      status: 'pending',
      createdAt: new Date(NOW.getTime() - PENDING_TTL_MS),
      expiresAt: NOW,
      verifiedAt: null,
      checkInFlightUntil: null,
    };
    const expiredVerified: VerificationRecord = {
      ...expiredPending,
      id: uuidFor(302),
      status: 'verified',
      verifiedAt: new Date(NOW.getTime() - 1_000),
      expiresAt: new Date(NOW.getTime() - 1),
    };
    repo.seed(expiredPending);
    repo.seed(expiredVerified);

    await expect(
      service.getForSession({ id: uuidFor(301), sessionSecret: SESSION_SECRET }),
    ).resolves.toBeNull();
    await expect(
      service.getForSession({ id: uuidFor(302), sessionSecret: SESSION_SECRET }),
    ).resolves.toBeNull();

    expect(calls).toHaveLength(0);
    expect(rateLimitStore.increments).toHaveLength(1);
  });

  it('returns null for malformed challenge ids with a plausible session secret without touching the repository', async () => {
    const { service, repo, calls } = setup(async () => responseResult(500));
    const malformedIds = [
      'not-a-uuid',
      'abc',
      '00000000000040008000000000000001',
      '00000000-0000-4000-8000-00000000000g',
    ];

    for (const id of malformedIds) {
      await expect(
        service.getForSession({ id, sessionSecret: SESSION_SECRET }),
      ).resolves.toBeNull();
    }

    expect(repo.findByIdCalls).toHaveLength(0);
    expect(calls).toHaveLength(0);
  });
});
