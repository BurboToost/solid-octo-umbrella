import { afterEach, describe, expect, it, vi } from 'vitest';
import { ORIGIN_ERROR_MESSAGES } from '@/lib/security/origin';
import {
  type SafeFetcher,
  type SafeFetchOptions,
  type SafeFetchResult,
} from '@/lib/security/safe-fetch';
import { Semaphore } from '@/lib/security/semaphore';
import type {
  ApiErrorBody,
  CheckVerificationResponse,
  PendingVerificationDto,
} from '@/lib/verification/api-types';
import {
  VERIFICATION_FAILURE_MESSAGES,
  type VerificationFailureReason,
} from '@/lib/verification/messages';
import {
  VERIFY_FILE_PATH,
  deriveVerificationToken,
  renderVerificationFile,
} from '@/lib/verification/token';
import type {
  RateLimitIncrementInput,
  RateLimitStore,
} from '@/server/rate-limit/limiter';
import { hashIp } from '@/server/request-ip';
import {
  SESSION_COOKIE_NAME,
  hashSessionSecret,
  isPlausibleSessionSecret,
  parseCookieHeader,
} from '@/server/session';
import {
  handleCheckVerification,
  handleCreateVerification,
  type VerificationHandlerDeps,
} from '@/server/verification/handler';
import {
  PENDING_TTL_MS,
  VERIFY_BUSY_WAIT_MS,
  VERIFY_SEMAPHORE_LIMIT,
  createVerificationService,
  type CheckVerificationResult,
  type CreateVerificationResult,
  type VerificationService,
} from '@/server/verification/service';
import type {
  VerificationRecord,
  VerificationRepository,
} from '@/server/verification/types';

const SECRET = 'test-secret-for-verification-handler-tests';
const NOW = new Date('2026-12-24T10:00:00.000Z');
const PENDING_EXPIRES_AT = new Date(NOW.getTime() + PENDING_TTL_MS);
const VERIFIED_UNTIL = '2027-01-23T10:00:00.000Z';
const DEFAULT_IP = '203.0.113.9';
const SESSION_SECRET = 'A'.repeat(43);
const OTHER_SESSION_SECRET = 'B'.repeat(43);
const NEXT_SESSION_SECRET = 'C'.repeat(43);
const challengeId = (n: number) =>
  `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

function cloneRecord(record: VerificationRecord): VerificationRecord {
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

class MemoryVerificationRepository implements VerificationRepository {
  private readonly records = new Map<string, VerificationRecord>();

  get count(): number {
    return this.records.size;
  }

  async deleteExpired(now: Date): Promise<void> {
    for (const [id, record] of this.records) {
      if (record.expiresAt.getTime() <= now.getTime()) {
        this.records.delete(id);
      }
    }
  }

  async deletePending(sessionHash: string, origin: string): Promise<void> {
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
    const record = this.records.get(id);
    return record ? cloneRecord(record) : null;
  }

  async insert(record: VerificationRecord): Promise<void> {
    this.records.set(record.id, cloneRecord(record));
  }

  async tryClaimCheck(
    id: string,
    now: Date,
    leaseUntil: Date,
  ): Promise<VerificationRecord | null> {
    const record = this.records.get(id);
    if (!record || record.status !== 'pending') {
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
    return cloneRecord(record);
  }

  async releaseCheck(id: string, leaseUntil: Date): Promise<void> {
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
    return cloneRecord(record);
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
    return newest ? cloneRecord(newest) : null;
  }
}

class MemoryRateLimitStore implements RateLimitStore {
  private readonly counts = new Map<string, number>();

  async increment(input: RateLimitIncrementInput): Promise<number> {
    const key = `${input.keyHash}\u0000${input.action}\u0000${input.windowStart.toISOString()}`;
    const next = (this.counts.get(key) ?? 0) + 1;
    this.counts.set(key, next);
    return next;
  }

  async deleteOlderThan(): Promise<void> {
    // No cleanup needed for the in-memory test double.
  }
}

interface HarnessOptions {
  fetchHandler?: (
    url: string,
    options: SafeFetchOptions,
  ) => Promise<SafeFetchResult>;
  now?: () => Date;
  newId?: () => string;
  newSessionSecret?: () => string;
  semaphore?: Semaphore;
}

function setup(options: HarnessOptions = {}) {
  const repo = new MemoryVerificationRepository();
  const rateLimitStore = new MemoryRateLimitStore();
  const fetchCalls: Array<{ url: string; options: SafeFetchOptions }> = [];
  const fetchHandler =
    options.fetchHandler ?? (async () => fetchResult(404));
  const fetcher: SafeFetcher = async (url, fetchOptions) => {
    fetchCalls.push({ url, options: fetchOptions });
    return fetchHandler(url, fetchOptions);
  };
  let idCounter = 0;
  const newId =
    options.newId ??
    (() => {
      idCounter += 1;
      return challengeId(idCounter);
    });
  const semaphore = options.semaphore ?? new Semaphore(VERIFY_SEMAPHORE_LIMIT);
  const service = createVerificationService({
    repo,
    rateLimitStore,
    fetcher,
    semaphore,
    appSecret: SECRET,
    now: options.now ?? (() => NOW),
    newId,
  });
  const deps: VerificationHandlerDeps = {
    service,
    appSecret: SECRET,
    newSessionSecret: options.newSessionSecret ?? (() => SESSION_SECRET),
  };
  return { repo, rateLimitStore, fetchCalls, deps, service, semaphore };
}

function fetchResult(status: number, body: Buffer | string = ''): SafeFetchResult {
  return {
    status,
    headers: {},
    body: Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8'),
    url: 'https://example.com/',
    truncated: false,
  };
}

function matchingFile(id: string): SafeFetchResult {
  return fetchResult(
    200,
    renderVerificationFile(deriveVerificationToken(SECRET, id)),
  );
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

async function flushMicrotasks(iterations = 100): Promise<void> {
  for (let i = 0; i < iterations; i += 1) {
    await Promise.resolve();
  }
}

function req(body: unknown, sessionSecret?: string, ip = DEFAULT_IP): Request {
  const headers = new Headers({
    'content-type': 'application/json',
    'x-forwarded-for': ip,
  });
  if (sessionSecret !== undefined) {
    headers.set('cookie', `${SESSION_COOKIE_NAME}=${sessionSecret}`);
  }
  return new Request('http://localhost/api/verifications', {
    method: 'POST',
    headers,
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function reqWithCookieHeader(cookieHeader: string, body: unknown = {}): Request {
  return new Request('http://localhost/api/verifications', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-forwarded-for': DEFAULT_IP,
      cookie: cookieHeader,
    },
    body: JSON.stringify(body),
  });
}

function expectNoStoreJson(res: Response): void {
  expect(res.headers.get('cache-control')).toBe('no-store');
  expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
}

function sessionCookieFrom(res: Response): string {
  const secret = parseCookieHeader(
    res.headers.get('set-cookie'),
    SESSION_COOKIE_NAME,
  );
  expect(isPlausibleSessionSecret(secret)).toBe(true);
  if (!secret) {
    throw new Error('Expected response to set a session cookie');
  }
  return secret;
}

async function createPending(
  harness: ReturnType<typeof setup>,
  options: { url?: string; cookie?: string } = {},
) {
  const cookie = options.cookie ?? SESSION_SECRET;
  const res = await handleCreateVerification(
    req({ url: options.url ?? 'https://example.com' }, cookie),
    harness.deps,
  );
  expect(res.status).toBe(201);
  expectNoStoreJson(res);
  const body = (await res.json()) as PendingVerificationDto;
  return { res, body, cookie };
}

function stubbedService(overrides: Partial<VerificationService>): VerificationService {
  return {
    create: vi.fn(
      async (): Promise<CreateVerificationResult> => ({
        status: 'invalid_url',
        code: 'blocked_host',
      }),
    ),
    check: vi.fn(
      async (): Promise<CheckVerificationResult> => ({ status: 'not_found' }),
    ),
    getForSession: vi.fn(async () => null),
    ...overrides,
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('handleCreateVerification', () => {
  it('creates a pending challenge with the exact cookie, DTO, file content, and no-store headers', async () => {
    const harness = setup();
    const res = await handleCreateVerification(
      req({ url: 'example.com/path?x=1' }),
      harness.deps,
    );

    expect(res.status).toBe(201);
    expectNoStoreJson(res);
    const cookie = res.headers.get('set-cookie');
    expect(cookie).toMatch(
      /^vscan_session=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax$/,
    );
    expect(cookie).toBe(
      `vscan_session=${SESSION_SECRET}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`,
    );

    const body = (await res.json()) as PendingVerificationDto;
    expect(body).toEqual({
      id: challengeId(1),
      status: 'pending',
      origin: 'https://example.com',
      filePath: '/.well-known/site-scan-verify.txt',
      fileContent: `site-scan-verify=${deriveVerificationToken(SECRET, challengeId(1))}\n`,
      expiresAt: '2026-12-25T10:00:00.000Z',
    });
    expect(body.filePath).toBe(VERIFY_FILE_PATH);
    expect(body.expiresAt).toBe(PENDING_EXPIRES_AT.toISOString());
    expect(JSON.stringify(body)).not.toContain(SECRET);
    expect(JSON.stringify(body)).not.toContain('path?x=1');
    expect(harness.fetchCalls).toHaveLength(0);
    await expect(
      harness.service.getForSession({
        id: body.id,
        sessionSecret: SESSION_SECRET,
      }),
    ).resolves.toEqual(body);
  });

  it('generates a plausible session secret when no cookie is sent and accepts it on the next create', async () => {
    const harness = setup();
    const deps: VerificationHandlerDeps = {
      service: harness.service,
      appSecret: SECRET,
    };

    const first = await handleCreateVerification(
      req({ url: 'https://example.com' }),
      deps,
    );
    expect(first.status).toBe(201);
    expectNoStoreJson(first);
    expect(first.headers.get('set-cookie')).toMatch(
      /^vscan_session=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax$/,
    );
    const cookie = sessionCookieFrom(first);
    expect(cookie).not.toBe(SESSION_SECRET);
    const firstBody = (await first.json()) as PendingVerificationDto;

    const second = await handleCreateVerification(
      req({ url: 'https://example.com/another-path' }, cookie),
      deps,
    );
    expect(second.status).toBe(200);
    expectNoStoreJson(second);
    expect(second.headers.get('set-cookie')).toBeNull();
    expect(await second.json()).toEqual(firstBody);
  });

  it('ignores an implausible session cookie and issues a fresh one', async () => {
    const newSessionSecret = vi.fn(() => NEXT_SESSION_SECRET);
    const harness = setup({ newSessionSecret });

    const res = await handleCreateVerification(
      req({ url: 'https://example.com' }, 'not-a-valid-session'),
      harness.deps,
    );

    expect(res.status).toBe(201);
    expectNoStoreJson(res);
    expect(newSessionSecret).toHaveBeenCalledTimes(1);
    expect(res.headers.get('set-cookie')).toBe(
      `vscan_session=${NEXT_SESSION_SECRET}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`,
    );
  });

  it('reuses the existing pending challenge for the same session with 200 and no new cookie', async () => {
    const newSessionSecret = vi.fn(() => NEXT_SESSION_SECRET);
    const harness = setup({ newSessionSecret });
    const first = await handleCreateVerification(
      req({ url: 'https://example.com/path?x=1' }),
      harness.deps,
    );
    expect(first.status).toBe(201);
    const firstBody = (await first.json()) as PendingVerificationDto;
    const cookie = sessionCookieFrom(first);
    expect(cookie).toBe(NEXT_SESSION_SECRET);
    newSessionSecret.mockClear();

    const second = await handleCreateVerification(
      req({ url: 'https://example.com/other' }, cookie),
      harness.deps,
    );

    expect(second.status).toBe(200);
    expectNoStoreJson(second);
    expect(second.headers.get('set-cookie')).toBeNull();
    expect(await second.json()).toEqual(firstBody);
    expect(newSessionSecret).not.toHaveBeenCalled();
    expect(harness.repo.count).toBe(1);
  });

  it('finds the session cookie among other cookies without issuing a new one', async () => {
    const harness = setup();
    const first = await handleCreateVerification(
      req({ url: 'https://example.com' }),
      harness.deps,
    );
    expect(first.status).toBe(201);
    const firstBody = (await first.json()) as PendingVerificationDto;

    const second = await handleCreateVerification(
      reqWithCookieHeader(
        `theme=dark; ${SESSION_COOKIE_NAME}=${SESSION_SECRET}; other=1`,
        { url: 'https://example.com/' },
      ),
      harness.deps,
    );

    expect(second.status).toBe(200);
    expectNoStoreJson(second);
    expect(second.headers.get('set-cookie')).toBeNull();
    expect(await second.json()).toEqual(firstBody);
  });

  it('creates a different challenge with 201 when startOver is true and keeps the existing session', async () => {
    const newSessionSecret = vi.fn(() => NEXT_SESSION_SECRET);
    const harness = setup({ newSessionSecret });
    const first = await handleCreateVerification(
      req({ url: 'https://example.com' }),
      harness.deps,
    );
    expect(first.status).toBe(201);
    const firstBody = (await first.json()) as PendingVerificationDto;
    const cookie = sessionCookieFrom(first);
    newSessionSecret.mockClear();

    const second = await handleCreateVerification(
      req({ url: 'https://example.com/a?b=1', startOver: true }, cookie),
      harness.deps,
    );

    expect(second.status).toBe(201);
    expectNoStoreJson(second);
    expect(second.headers.get('set-cookie')).toBeNull();
    const secondBody = (await second.json()) as PendingVerificationDto;
    expect(secondBody.id).not.toBe(firstBody.id);
    expect(secondBody).toEqual({
      id: challengeId(2),
      status: 'pending',
      origin: 'https://example.com',
      filePath: VERIFY_FILE_PATH,
      fileContent: `site-scan-verify=${deriveVerificationToken(SECRET, challengeId(2))}\n`,
      expiresAt: '2026-12-25T10:00:00.000Z',
    });
    expect(secondBody.fileContent).not.toBe(firstBody.fileContent);
    expect(newSessionSecret).not.toHaveBeenCalled();

    const oldCheck = await handleCheckVerification(
      req({}, cookie),
      firstBody.id,
      harness.deps,
    );
    expect(oldCheck.status).toBe(404);
    expect(harness.fetchCalls).toHaveLength(0);
  });

  it('rejects malformed JSON, schema violations, and extra fields with 400 invalid_request', async () => {
    const create = vi.fn(
      async (): Promise<CreateVerificationResult> => ({
        status: 'invalid_url',
        code: 'blocked_host',
      }),
    );
    const check = vi.fn(
      async (): Promise<CheckVerificationResult> => ({ status: 'not_found' }),
    );
    const newSessionSecret = vi.fn(() => NEXT_SESSION_SECRET);
    const service = stubbedService({ create, check });
    const deps: VerificationHandlerDeps = {
      service,
      appSecret: SECRET,
      newSessionSecret,
    };
    const marker = 'echo-me-not-8f3a';
    const cases: Array<{ name: string; request: Request }> = [
      {
        name: 'malformed JSON',
        request: req(`{"url":"https://example.com","extra":"${marker}"`),
      },
      { name: 'empty body', request: req('') },
      { name: 'JSON null', request: req('null') },
      { name: 'JSON array', request: req('[]') },
      { name: 'missing url', request: req({}) },
      { name: 'empty url', request: req({ url: '' }) },
      { name: 'non-string url', request: req({ url: 42 }) },
      {
        name: 'overlong url',
        request: req({ url: `https://example.com/${'a'.repeat(2048)}` }),
      },
      {
        name: 'non-boolean startOver',
        request: req({ url: 'https://example.com', startOver: 'yes' }),
      },
      {
        name: 'extra property',
        request: req({ url: 'https://example.com', extra: marker }),
      },
      {
        name: 'extra property with existing session',
        request: req({ url: 'https://example.com', extra: marker }, SESSION_SECRET),
      },
    ];

    for (const testCase of cases) {
      const res = await handleCreateVerification(testCase.request, deps);
      expect(res.status, testCase.name).toBe(400);
      expectNoStoreJson(res);
      expect(res.headers.get('set-cookie'), testCase.name).toBeNull();
      const text = await res.text();
      expect(text, testCase.name).not.toContain(marker);
      expect(text, testCase.name).not.toContain('https://example.com');
      const body = JSON.parse(text) as ApiErrorBody;
      expect(body, testCase.name).toEqual({
        error: 'invalid_request',
        message: expect.any(String),
      });
      expect(body.message.length, testCase.name).toBeGreaterThan(0);
    }

    expect(create).not.toHaveBeenCalled();
    expect(check).not.toHaveBeenCalled();
    expect(newSessionSecret).not.toHaveBeenCalled();
  });

  it('returns 400 invalid_url with the origin message and no cookie for private or malformed URLs', async () => {
    const cases: Array<{ url: string; code: keyof typeof ORIGIN_ERROR_MESSAGES }> = [
      { url: 'http://127.0.0.1', code: 'blocked_host' },
      { url: 'http://localhost', code: 'blocked_host' },
      { url: 'ftp://example.com', code: 'unsupported_scheme' },
      { url: 'https://user:pass@example.com', code: 'credentials_not_allowed' },
      { url: 'https://example.com:8443', code: 'non_standard_port' },
      { url: '   ', code: 'empty_input' },
      { url: 'not a url', code: 'invalid_url' },
    ];

    for (const testCase of cases) {
      const harness = setup();
      const res = await handleCreateVerification(
        req({ url: testCase.url }, SESSION_SECRET),
        harness.deps,
      );
      expect(res.status, testCase.url).toBe(400);
      expectNoStoreJson(res);
      expect(res.headers.get('set-cookie'), testCase.url).toBeNull();
      const text = await res.text();
      expect(text, testCase.url).not.toContain(testCase.url);
      expect(JSON.parse(text), testCase.url).toEqual({
        error: 'invalid_url',
        message: ORIGIN_ERROR_MESSAGES[testCase.code],
      });
      expect(harness.repo.count, testCase.url).toBe(0);
      expect(harness.fetchCalls, testCase.url).toHaveLength(0);
    }

    const fresh = setup();
    const withoutCookie = await handleCreateVerification(
      req({ url: 'http://127.0.0.1' }),
      fresh.deps,
    );
    expect(withoutCookie.status).toBe(400);
    expectNoStoreJson(withoutCookie);
    expect(withoutCookie.headers.get('set-cookie')).toBeNull();
    expect(await withoutCookie.json()).toEqual({
      error: 'invalid_url',
      message: ORIGIN_ERROR_MESSAGES.blocked_host,
    });
  });

  it('allows 10 new challenges from one IP and returns 429 with Retry-After on the 11th', async () => {
    const harness = setup();

    for (let index = 1; index <= 10; index += 1) {
      const secret = `${'A'.repeat(42)}${String.fromCharCode(64 + index)}`;
      const res = await handleCreateVerification(
        req({ url: `https://site-${index}.example` }, secret),
        harness.deps,
      );
      expect(res.status, `challenge ${index}`).toBe(201);
      expectNoStoreJson(res);
      expect(res.headers.get('set-cookie'), `challenge ${index}`).toBeNull();
      const body = (await res.json()) as PendingVerificationDto;
      expect(body.id).toBe(challengeId(index));
    }
    expect(harness.repo.count).toBe(10);

    const eleventh = await handleCreateVerification(
      req({ url: 'https://site-11.example' }, `${'A'.repeat(42)}K`),
      harness.deps,
    );

    expect(eleventh.status).toBe(429);
    expectNoStoreJson(eleventh);
    expect(eleventh.headers.get('set-cookie')).toBeNull();
    expect(eleventh.headers.get('retry-after')).toBe('3600');
    const body = (await eleventh.json()) as ApiErrorBody;
    expect(body).toEqual({
      error: 'rate_limited',
      message: expect.any(String),
      retryAfterSeconds: 3600,
    });
    expect(eleventh.headers.get('retry-after')).toBe(
      String(body.retryAfterSeconds),
    );
    expect(harness.repo.count).toBe(10);
  });

  it('returns 200 with a verified DTO when the session already verified the origin', async () => {
    const harness = setup({
      fetchHandler: async () => matchingFile(challengeId(1)),
    });
    const created = await createPending(harness);
    const check = await handleCheckVerification(
      req({}, SESSION_SECRET),
      created.body.id,
      harness.deps,
    );
    expect(check.status).toBe(200);
    expectNoStoreJson(check);
    expect(await check.json()).toEqual({
      verified: true,
      id: challengeId(1),
      origin: 'https://example.com',
      verifiedUntil: VERIFIED_UNTIL,
    });
    expect(harness.fetchCalls).toHaveLength(1);

    const again = await handleCreateVerification(
      req({ url: 'https://example.com/another' }, SESSION_SECRET),
      harness.deps,
    );

    expect(again.status).toBe(200);
    expectNoStoreJson(again);
    expect(again.headers.get('set-cookie')).toBeNull();
    expect(await again.json()).toEqual({
      id: challengeId(1),
      status: 'verified',
      origin: 'https://example.com',
      verifiedUntil: VERIFIED_UNTIL,
    });
    expect(harness.fetchCalls).toHaveLength(1);
  });
});

describe('handleCheckVerification', () => {
  it('returns 404 not_found without calling the service when the session cookie is missing or malformed', async () => {
    const check = vi.fn(
      async (): Promise<CheckVerificationResult> => ({ status: 'not_found' }),
    );
    const service = stubbedService({ check });
    const deps: VerificationHandlerDeps = { service, appSecret: SECRET };
    const cases: Array<{ name: string; request: Request }> = [
      { name: 'missing cookie', request: req({}) },
      { name: 'empty value', request: req({}, '') },
      { name: 'short value', request: req({}, 'short') },
      { name: 'too long', request: req({}, 'A'.repeat(44)) },
      { name: 'invalid characters', request: req({}, '!'.repeat(43)) },
      { name: 'other cookie only', request: reqWithCookieHeader('theme=dark') },
    ];

    for (const testCase of cases) {
      const res = await handleCheckVerification(
        testCase.request,
        challengeId(1),
        deps,
      );
      expect(res.status, testCase.name).toBe(404);
      expectNoStoreJson(res);
      expect(res.headers.get('set-cookie'), testCase.name).toBeNull();
      expect(res.headers.get('retry-after'), testCase.name).toBeNull();
      expect(await res.json(), testCase.name).toEqual({
        error: 'not_found',
        message: 'Verification request not found.',
      });
    }

    expect(check).not.toHaveBeenCalled();
  });

  it('returns 404 not_found for another session, a copied public token, or an unknown id without fetching', async () => {
    const harness = setup({
      fetchHandler: async () => matchingFile(challengeId(1)),
    });
    const { body } = await createPending(harness);
    const token = deriveVerificationToken(SECRET, body.id);
    expect(isPlausibleSessionSecret(token)).toBe(true);
    const cases: Array<[string, string, string]> = [
      ['other session', body.id, OTHER_SESSION_SECRET],
      ['copied public token', body.id, token],
      ['missing cookie', body.id, ''],
      ['unknown id', challengeId(999), SESSION_SECRET],
    ];

    for (const [name, id, secret] of cases) {
      const res = await handleCheckVerification(
        req({}, secret),
        id,
        harness.deps,
      );
      expect(res.status, name).toBe(404);
      expectNoStoreJson(res);
      expect(res.headers.get('set-cookie'), name).toBeNull();
      expect(await res.json(), name).toEqual({
        error: 'not_found',
        message: 'Verification request not found.',
      });
    }

    expect(harness.fetchCalls).toHaveLength(0);
    await expect(
      harness.service.getForSession({
        id: body.id,
        sessionSecret: SESSION_SECRET,
      }),
    ).resolves.toEqual(body);
  });

  it('returns 404 not_found for a malformed challenge id without repo access or fetching', async () => {
    const harness = setup({
      fetchHandler: async () => matchingFile(challengeId(1)),
    });
    const findByIdSpy = vi.spyOn(harness.repo, 'findById');

    const res = await handleCheckVerification(
      req({}, SESSION_SECRET),
      'not-a-uuid',
      harness.deps,
    );

    expect(res.status).toBe(404);
    expectNoStoreJson(res);
    expect(res.headers.get('set-cookie')).toBeNull();
    expect(await res.json()).toEqual({
      error: 'not_found',
      message: 'Verification request not found.',
    });
    expect(harness.fetchCalls).toHaveLength(0);
    expect(findByIdSpy).not.toHaveBeenCalled();
  });

  it('returns 200 failed http_error with the plain message when the file responds 404', async () => {
    const marker = 'hostile-response-marker';
    const harness = setup({
      fetchHandler: async () => fetchResult(404, `<html>${marker}</html>`),
    });
    const created = await createPending(harness);

    const res = await handleCheckVerification(
      req({}, SESSION_SECRET),
      created.body.id,
      harness.deps,
    );

    expect(res.status).toBe(200);
    expectNoStoreJson(res);
    expect(res.headers.get('set-cookie')).toBeNull();
    const text = await res.text();
    expect(text).not.toContain(marker);
    expect(text).not.toContain('site-scan-verify');
    expect(JSON.parse(text)).toEqual({
      verified: false,
      reason: 'http_error',
      message: VERIFICATION_FAILURE_MESSAGES.http_error,
    });
    expect(harness.fetchCalls).toHaveLength(1);
    expect(harness.fetchCalls[0].url).toBe(
      `https://example.com${VERIFY_FILE_PATH}`,
    );
  });

  it('maps every failure reason to a 200 failed response with its plain message', async () => {
    const reasons = Object.keys(
      VERIFICATION_FAILURE_MESSAGES,
    ) as VerificationFailureReason[];
    expect(reasons).toHaveLength(8);

    for (const reason of reasons) {
      const check = vi.fn(
        async (): Promise<CheckVerificationResult> => ({
          status: 'failed',
          reason,
        }),
      );
      const deps: VerificationHandlerDeps = {
        service: stubbedService({ check }),
        appSecret: SECRET,
      };

      const res = await handleCheckVerification(
        req({}, SESSION_SECRET),
        challengeId(1),
        deps,
      );

      expect(res.status, reason).toBe(200);
      expectNoStoreJson(res);
      expect(res.headers.get('set-cookie'), reason).toBeNull();
      expect(await res.json(), reason).toEqual({
        verified: false,
        reason,
        message: VERIFICATION_FAILURE_MESSAGES[reason],
      });
      expect(check).toHaveBeenCalledWith({
        id: challengeId(1),
        sessionHash: hashSessionSecret(SESSION_SECRET),
        ipHash: hashIp(SECRET, DEFAULT_IP),
      });
    }
  });

  it('verifies a matching file, returns the verified DTO, and repeats without another fetch', async () => {
    const harness = setup({
      fetchHandler: async () => matchingFile(challengeId(1)),
    });
    const created = await handleCreateVerification(
      req({ url: 'https://example.com' }),
      harness.deps,
    );
    expect(created.status).toBe(201);
    const createdBody = (await created.json()) as PendingVerificationDto;
    const cookie = sessionCookieFrom(created);
    expect(cookie).toBe(SESSION_SECRET);
    expect(harness.fetchCalls).toHaveLength(0);

    const res = await handleCheckVerification(
      req({}, cookie),
      createdBody.id,
      harness.deps,
    );

    expect(res.status).toBe(200);
    expectNoStoreJson(res);
    expect(res.headers.get('set-cookie')).toBeNull();
    const text = await res.text();
    expect(text).not.toContain('site-scan-verify');
    expect(JSON.parse(text)).toEqual({
      verified: true,
      id: challengeId(1),
      origin: 'https://example.com',
      verifiedUntil: VERIFIED_UNTIL,
    });
    expect(harness.fetchCalls).toHaveLength(1);
    expect(harness.fetchCalls[0].url).toBe(
      `https://example.com${VERIFY_FILE_PATH}`,
    );

    const repeat = await handleCheckVerification(
      req({}, cookie),
      createdBody.id,
      harness.deps,
    );
    expect(repeat.status).toBe(200);
    expectNoStoreJson(repeat);
    expect(repeat.headers.get('set-cookie')).toBeNull();
    expect(await repeat.json()).toEqual({
      verified: true,
      id: challengeId(1),
      origin: 'https://example.com',
      verifiedUntil: VERIFIED_UNTIL,
    });
    expect(harness.fetchCalls).toHaveLength(1);
  });

  it('returns 410 expired for an expired pending challenge without fetching', async () => {
    let clock = NOW;
    const harness = setup({
      now: () => clock,
      fetchHandler: async () => matchingFile(challengeId(1)),
    });
    const created = await createPending(harness);
    expect(created.body.expiresAt).toBe('2026-12-25T10:00:00.000Z');

    clock = new Date(NOW.getTime() + PENDING_TTL_MS);
    const res = await handleCheckVerification(
      req({}, SESSION_SECRET),
      created.body.id,
      harness.deps,
    );

    expect(res.status).toBe(410);
    expectNoStoreJson(res);
    expect(res.headers.get('set-cookie')).toBeNull();
    const text = await res.text();
    expect(text).not.toContain('site-scan-verify');
    const body = JSON.parse(text) as ApiErrorBody;
    expect(body).toEqual({ error: 'expired', message: expect.any(String) });
    expect(body.message.length).toBeGreaterThan(0);
    expect(harness.fetchCalls).toHaveLength(0);
  });

  it('returns 409 check_in_progress while another check is in flight, then completes the first', async () => {
    const gate = deferred<SafeFetchResult>();
    const harness = setup({ fetchHandler: async () => gate.promise });
    const created = await createPending(harness);

    const first = handleCheckVerification(
      req({}, SESSION_SECRET),
      created.body.id,
      harness.deps,
    );
    await flushMicrotasks();
    expect(harness.fetchCalls).toHaveLength(1);

    const second = await handleCheckVerification(
      req({}, SESSION_SECRET),
      created.body.id,
      harness.deps,
    );

    expect(second.status).toBe(409);
    expectNoStoreJson(second);
    expect(second.headers.get('set-cookie')).toBeNull();
    const secondText = await second.text();
    expect(secondText).not.toContain('site-scan-verify');
    const secondBody = JSON.parse(secondText) as ApiErrorBody;
    expect(secondBody).toEqual({
      error: 'check_in_progress',
      message: expect.any(String),
    });
    expect(secondBody.message.length).toBeGreaterThan(0);
    expect(harness.fetchCalls).toHaveLength(1);

    gate.resolve(matchingFile(challengeId(1)));
    const firstRes = await first;
    expect(firstRes.status).toBe(200);
    expectNoStoreJson(firstRes);
    expect(await firstRes.json()).toEqual({
      verified: true,
      id: challengeId(1),
      origin: 'https://example.com',
      verifiedUntil: VERIFIED_UNTIL,
    });
    expect(harness.fetchCalls).toHaveLength(1);
  });

  it('returns 429 with Retry-After when the challenge check limit is exhausted', async () => {
    const harness = setup({ fetchHandler: async () => fetchResult(404) });
    const created = await createPending(harness);

    for (let attempt = 1; attempt <= 10; attempt += 1) {
      const res = await handleCheckVerification(
        req({}, SESSION_SECRET),
        created.body.id,
        harness.deps,
      );
      expect(res.status, `attempt ${attempt}`).toBe(200);
      expectNoStoreJson(res);
      expect(await res.json(), `attempt ${attempt}`).toEqual({
        verified: false,
        reason: 'http_error',
        message: VERIFICATION_FAILURE_MESSAGES.http_error,
      });
    }
    expect(harness.fetchCalls).toHaveLength(10);

    const limited = await handleCheckVerification(
      req({}, SESSION_SECRET),
      created.body.id,
      harness.deps,
    );

    expect(limited.status).toBe(429);
    expectNoStoreJson(limited);
    expect(limited.headers.get('set-cookie')).toBeNull();
    expect(limited.headers.get('retry-after')).toBe('3600');
    const body = (await limited.json()) as ApiErrorBody;
    expect(body).toEqual({
      error: 'rate_limited',
      message: expect.any(String),
      retryAfterSeconds: 3600,
    });
    expect(limited.headers.get('retry-after')).toBe(String(body.retryAfterSeconds));
    expect(harness.fetchCalls).toHaveLength(10);
  });

  it('returns 503 busy with Retry-After 5 when the fetch semaphore is saturated', async () => {
    const semaphore = new Semaphore(VERIFY_SEMAPHORE_LIMIT);
    const harness = setup({
      semaphore,
      fetchHandler: async () => matchingFile(challengeId(1)),
    });
    const created = await createPending(harness);
    const heldOne = await semaphore.acquire(0);
    const heldTwo = await semaphore.acquire(0);
    expect(heldOne).toBeTypeOf('function');
    expect(heldTwo).toBeTypeOf('function');

    vi.useFakeTimers();
    try {
      const pending = handleCheckVerification(
        req({}, SESSION_SECRET),
        created.body.id,
        harness.deps,
      );
      await flushMicrotasks();
      await vi.advanceTimersByTimeAsync(VERIFY_BUSY_WAIT_MS);
      const res = await pending;

      expect(res.status).toBe(503);
      expectNoStoreJson(res);
      expect(res.headers.get('set-cookie')).toBeNull();
      expect(res.headers.get('retry-after')).toBe('5');
      expect(await res.json()).toEqual({
        error: 'busy',
        message: expect.any(String),
        retryAfterSeconds: 5,
      });
      expect(harness.fetchCalls).toHaveLength(0);
      await expect(harness.repo.findById(created.body.id)).resolves.toMatchObject({
        status: 'pending',
        checkInFlightUntil: null,
      });
    } finally {
      vi.useRealTimers();
      heldOne?.();
      heldTwo?.();
    }
  });

  it('returns 200 verified with the expected verifiedUntil under the fixed clock', async () => {
    const harness = setup({
      fetchHandler: async () => matchingFile(challengeId(1)),
    });
    const created = await createPending(harness);
    const res = await handleCheckVerification(
      req({}, SESSION_SECRET),
      created.body.id,
      harness.deps,
    );
    expect(res.status).toBe(200);
    expectNoStoreJson(res);
    const body = (await res.json()) as CheckVerificationResponse;
    expect(body).toEqual({
      verified: true,
      id: challengeId(1),
      origin: 'https://example.com',
      verifiedUntil: '2027-01-23T10:00:00.000Z',
    });
    expect(harness.repo.count).toBe(1);
  });
});

describe('service interaction mapping', () => {
  it('passes the parsed URL, startOver flag, hashed session, and hashed IP to create', async () => {
    const create = vi.fn(
      async (): Promise<CreateVerificationResult> => ({
        status: 'invalid_url',
        code: 'blocked_host',
      }),
    );
    const newSessionSecret = vi.fn(() => NEXT_SESSION_SECRET);
    const deps: VerificationHandlerDeps = {
      service: stubbedService({ create }),
      appSecret: SECRET,
      newSessionSecret,
    };

    const res = await handleCreateVerification(
      req(
        { url: 'https://example.com/path?x=1', startOver: true },
        OTHER_SESSION_SECRET,
        '198.51.100.7, 10.0.0.1',
      ),
      deps,
    );

    expect(res.status).toBe(400);
    expectNoStoreJson(res);
    expect(create).toHaveBeenCalledWith({
      url: 'https://example.com/path?x=1',
      startOver: true,
      sessionHash: hashSessionSecret(OTHER_SESSION_SECRET),
      ipHash: hashIp(SECRET, '198.51.100.7'),
    });
    expect(newSessionSecret).not.toHaveBeenCalled();
  });

  it('passes the path id, hashed session, and hashed IP to check', async () => {
    const check = vi.fn(
      async (): Promise<CheckVerificationResult> => ({ status: 'not_found' }),
    );
    const deps: VerificationHandlerDeps = {
      service: stubbedService({ check }),
      appSecret: SECRET,
    };

    const res = await handleCheckVerification(
      req({}, SESSION_SECRET, '198.51.100.8'),
      challengeId(900),
      deps,
    );

    expect(res.status).toBe(404);
    expectNoStoreJson(res);
    expect(await res.json()).toEqual({
      error: 'not_found',
      message: 'Verification request not found.',
    });
    expect(check).toHaveBeenCalledWith({
      id: challengeId(900),
      sessionHash: hashSessionSecret(SESSION_SECRET),
      ipHash: hashIp(SECRET, '198.51.100.8'),
    });
  });

  it('echoes service retryAfterSeconds into Retry-After for 429 responses from create and check', async () => {
    for (const retryAfterSeconds of [1, 37, 3600]) {
      const create = vi.fn(
        async (): Promise<CreateVerificationResult> => ({
          status: 'rate_limited',
          retryAfterSeconds,
        }),
      );
      const check = vi.fn(
        async (): Promise<CheckVerificationResult> => ({
          status: 'rate_limited',
          retryAfterSeconds,
        }),
      );
      const deps: VerificationHandlerDeps = {
        service: stubbedService({ create, check }),
        appSecret: SECRET,
      };

      const createRes = await handleCreateVerification(
        req({ url: 'https://example.com' }),
        deps,
      );
      expect(createRes.status).toBe(429);
      expectNoStoreJson(createRes);
      expect(createRes.headers.get('set-cookie')).toBeNull();
      expect(createRes.headers.get('retry-after')).toBe(String(retryAfterSeconds));
      expect(await createRes.json()).toEqual({
        error: 'rate_limited',
        message: expect.any(String),
        retryAfterSeconds,
      });

      const checkRes = await handleCheckVerification(
        req({}, SESSION_SECRET),
        challengeId(1),
        deps,
      );
      expect(checkRes.status).toBe(429);
      expectNoStoreJson(checkRes);
      expect(checkRes.headers.get('retry-after')).toBe(String(retryAfterSeconds));
      expect(await checkRes.json()).toEqual({
        error: 'rate_limited',
        message: expect.any(String),
        retryAfterSeconds,
      });
    }
  });

  it('maps a busy result to 503 with the matching Retry-After', async () => {
    const check = vi.fn(
      async (): Promise<CheckVerificationResult> => ({
        status: 'busy',
        retryAfterSeconds: 5,
      }),
    );
    const deps: VerificationHandlerDeps = {
      service: stubbedService({ check }),
      appSecret: SECRET,
    };

    const res = await handleCheckVerification(
      req({}, SESSION_SECRET),
      challengeId(1),
      deps,
    );

    expect(res.status).toBe(503);
    expectNoStoreJson(res);
    expect(res.headers.get('set-cookie')).toBeNull();
    expect(res.headers.get('retry-after')).toBe('5');
    expect(await res.json()).toEqual({
      error: 'busy',
      message: expect.any(String),
      retryAfterSeconds: 5,
    });
  });
});
