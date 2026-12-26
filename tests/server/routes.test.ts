import { afterEach, describe, expect, it, vi } from 'vitest';
import type {
  CheckVerificationResponse,
  PendingVerificationDto,
} from '@/lib/verification/api-types';
import { VERIFY_FILE_PATH } from '@/lib/verification/token';
import { hashIp } from '@/server/request-ip';
import {
  SESSION_COOKIE_NAME,
  hashSessionSecret,
  parseCookieHeader,
} from '@/server/session';
import type { VerificationHandlerDeps } from '@/server/verification/handler';
import type {
  CheckVerificationResult,
  CreateVerificationResult,
  VerificationService,
} from '@/server/verification/service';
import type { VerificationRecord } from '@/server/verification/types';

const SECRET = 'test-secret-for-verification-route-tests';
const NOW = new Date('2026-12-24T10:00:00.000Z');
const SESSION_SECRET = 'A'.repeat(43);
const CREATE_CHALLENGE_ID = '00000000-0000-4000-8000-000000000001';
const CHECK_CHALLENGE_ID = '00000000-0000-4000-8000-000000000002';

function stubService(overrides: Partial<VerificationService>): VerificationService {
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
  vi.doUnmock('@/server/container');
  vi.resetModules();
  vi.restoreAllMocks();
});

describe('API route handlers', () => {
  it('POST /api/verifications exports Node dynamic config and delegates to the create handler', async () => {
    const record: VerificationRecord = {
      id: CREATE_CHALLENGE_ID,
      origin: 'https://example.com',
      sessionHash: 'stub-session-hash',
      status: 'pending',
      createdAt: NOW,
      expiresAt: new Date(NOW.getTime() + 86_400_000),
      verifiedAt: null,
      checkInFlightUntil: null,
    };
    const create = vi.fn(
      async (): Promise<CreateVerificationResult> => ({
        status: 'pending',
        record,
        fileContent: 'site-scan-verify=stub-token\n',
        created: true,
      }),
    );
    const deps: VerificationHandlerDeps = {
      service: stubService({ create }),
      appSecret: SECRET,
      newSessionSecret: () => SESSION_SECRET,
    };
    const getVerificationHandlerDeps = vi.fn(() => deps);
    vi.resetModules();
    vi.doMock('@/server/container', () => ({ getVerificationHandlerDeps }));

    const route = await import('@/app/api/verifications/route');

    expect(route.runtime).toBe('nodejs');
    expect(route.dynamic).toBe('force-dynamic');
    expect(typeof route.POST).toBe('function');

    const request = new Request('http://localhost/api/verifications', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    });
    const res = await route.POST(request);

    expect(getVerificationHandlerDeps).toHaveBeenCalledTimes(1);
    expect(create).toHaveBeenCalledWith({
      url: 'https://example.com',
      startOver: undefined,
      sessionHash: hashSessionSecret(SESSION_SECRET),
      ipHash: hashIp(SECRET, 'unknown'),
    });
    expect(res.status).toBe(201);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(
      parseCookieHeader(res.headers.get('set-cookie'), SESSION_COOKIE_NAME),
    ).toBe(SESSION_SECRET);
    const body = (await res.json()) as PendingVerificationDto;
    expect(body).toEqual({
      id: CREATE_CHALLENGE_ID,
      status: 'pending',
      origin: 'https://example.com',
      filePath: VERIFY_FILE_PATH,
      fileContent: 'site-scan-verify=stub-token\n',
      expiresAt: '2026-12-25T10:00:00.000Z',
    });
  });

  it('POST /api/verifications/[id]/check awaits params and passes the id to the check handler', async () => {
    const record: VerificationRecord = {
      id: CHECK_CHALLENGE_ID,
      origin: 'https://example.com',
      sessionHash: 'stub-session-hash',
      status: 'verified',
      createdAt: NOW,
      expiresAt: new Date('2027-01-23T10:00:00.000Z'),
      verifiedAt: NOW,
      checkInFlightUntil: null,
    };
    const check = vi.fn(
      async (): Promise<CheckVerificationResult> => ({
        status: 'verified',
        record,
      }),
    );
    const deps: VerificationHandlerDeps = {
      service: stubService({ check }),
      appSecret: SECRET,
    };
    const getVerificationHandlerDeps = vi.fn(() => deps);
    vi.resetModules();
    vi.doMock('@/server/container', () => ({ getVerificationHandlerDeps }));

    const route = await import('@/app/api/verifications/[id]/check/route');

    expect(route.runtime).toBe('nodejs');
    expect(route.dynamic).toBe('force-dynamic');
    expect(typeof route.POST).toBe('function');

    const request = new Request(
      `http://localhost/api/verifications/${CHECK_CHALLENGE_ID}/check`,
      {
        method: 'POST',
        headers: { cookie: `${SESSION_COOKIE_NAME}=${SESSION_SECRET}` },
      },
    );
    const res = await route.POST(request, {
      params: Promise.resolve({ id: CHECK_CHALLENGE_ID }),
    });

    expect(getVerificationHandlerDeps).toHaveBeenCalledTimes(1);
    expect(check).toHaveBeenCalledWith({
      id: CHECK_CHALLENGE_ID,
      sessionHash: hashSessionSecret(SESSION_SECRET),
      ipHash: hashIp(SECRET, 'unknown'),
    });
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as CheckVerificationResponse;
    expect(body).toEqual({
      verified: true,
      id: CHECK_CHALLENGE_ID,
      origin: 'https://example.com',
      verifiedUntil: '2027-01-23T10:00:00.000Z',
    });
  });
});
