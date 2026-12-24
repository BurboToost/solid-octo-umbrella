import { afterEach, describe, expect, it, vi } from 'vitest';
import type { SafeFetcher } from '@/lib/security/safe-fetch';
import type { VerificationService, VerificationServiceDeps } from '@/server/verification/service';

afterEach(() => {
  vi.doUnmock('@/server/config');
  vi.doUnmock('@/db/client');
  vi.doUnmock('@/db/verification-repository');
  vi.doUnmock('@/db/rate-limit-store');
  vi.doUnmock('@/lib/security/safe-fetch');
  vi.doUnmock('@/server/verification/service');
  vi.unstubAllEnvs();
  vi.resetModules();
  vi.restoreAllMocks();
});

describe('server container', () => {
  it('imports with env unset and only fails on the first call that builds the service', async () => {
    vi.resetModules();
    vi.stubEnv('DATABASE_URL', '');
    vi.stubEnv('APP_SECRET', '');
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    try {
      const configModule = await import('@/server/config');
      const container = await import('@/server/container');

      expect(typeof container.getVerificationService).toBe('function');
      expect(typeof container.getVerificationHandlerDeps).toBe('function');
      expect(logSpy).not.toHaveBeenCalled();
      expect(errorSpy).not.toHaveBeenCalled();
      expect(warnSpy).not.toHaveBeenCalled();

      expect(() => container.getVerificationHandlerDeps()).toThrow(
        configModule.ConfigError,
      );
      expect(() => container.getVerificationService()).toThrow(/DATABASE_URL/);
      expect(logSpy).not.toHaveBeenCalled();
      expect(errorSpy).not.toHaveBeenCalled();
      expect(warnSpy).not.toHaveBeenCalled();
    } finally {
      logSpy.mockRestore();
      errorSpy.mockRestore();
      warnSpy.mockRestore();
    }
  });

  it('builds dependencies lazily once and shares the cached service between exports', async () => {
    vi.resetModules();
    const config = {
      databaseUrl: 'postgres://user:pass@db.example.neon.tech/neondb',
      appSecret: 's'.repeat(32),
    };
    const database = { name: 'fake-database' };
    const fetcher: SafeFetcher = vi.fn();
    const service: VerificationService = {
      create: vi.fn(async () => {
        throw new Error('not called');
      }),
      check: vi.fn(async () => {
        throw new Error('not called');
      }),
      getForSession: vi.fn(async () => null),
    };
    const repoDbCalls: unknown[] = [];
    const storeDbCalls: unknown[] = [];
    const repoInstances: unknown[] = [];
    const storeInstances: unknown[] = [];
    let createdDeps: VerificationServiceDeps | undefined;

    const loadConfig = vi.fn(() => config);
    const createDatabase = vi.fn(() => database);
    const createSafeFetcher = vi.fn(() => fetcher);
    const createVerificationService = vi.fn((deps: VerificationServiceDeps) => {
      createdDeps = deps;
      return service;
    });

    vi.doMock('@/server/config', () => ({ loadConfig }));
    vi.doMock('@/db/client', () => ({ createDatabase }));
    vi.doMock('@/db/verification-repository', () => ({
      DrizzleVerificationRepository: class {
        constructor(db: unknown) {
          repoDbCalls.push(db);
          repoInstances.push(this);
        }
      },
    }));
    vi.doMock('@/db/rate-limit-store', () => ({
      DrizzleRateLimitStore: class {
        constructor(db: unknown) {
          storeDbCalls.push(db);
          storeInstances.push(this);
        }
      },
    }));
    vi.doMock('@/lib/security/safe-fetch', () => ({ createSafeFetcher }));
    vi.doMock('@/server/verification/service', async (importOriginal) => {
      const actual =
        await importOriginal<typeof import('@/server/verification/service')>();
      return { ...actual, createVerificationService };
    });

    const container = await import('@/server/container');

    expect(loadConfig).not.toHaveBeenCalled();
    expect(createDatabase).not.toHaveBeenCalled();
    expect(createSafeFetcher).not.toHaveBeenCalled();
    expect(createVerificationService).not.toHaveBeenCalled();

    const deps = container.getVerificationHandlerDeps();
    expect(deps).toEqual({ service, appSecret: config.appSecret });
    expect(container.getVerificationService()).toBe(service);
    expect(container.getVerificationHandlerDeps()).toEqual({
      service,
      appSecret: config.appSecret,
    });

    expect(loadConfig).toHaveBeenCalledTimes(1);
    expect(loadConfig).toHaveBeenCalledWith();
    expect(createDatabase).toHaveBeenCalledTimes(1);
    expect(createDatabase).toHaveBeenCalledWith(config.databaseUrl);
    expect(createSafeFetcher).toHaveBeenCalledTimes(1);
    expect(createVerificationService).toHaveBeenCalledTimes(1);
    expect(repoDbCalls).toEqual([database]);
    expect(storeDbCalls).toEqual([database]);
    expect(createdDeps).toBeDefined();
    expect(createdDeps?.repo).toBe(repoInstances[0]);
    expect(createdDeps?.rateLimitStore).toBe(storeInstances[0]);
    expect(createdDeps?.fetcher).toBe(fetcher);
    expect(createdDeps?.appSecret).toBe(config.appSecret);

    const semaphore = createdDeps?.semaphore;
    expect(semaphore).toBeDefined();
    if (!semaphore) {
      throw new Error('Expected a semaphore in the service dependencies');
    }
    const slotOne = await semaphore.acquire(0);
    const slotTwo = await semaphore.acquire(0);
    const slotThree = await semaphore.acquire(0);
    expect(slotOne).toBeTypeOf('function');
    expect(slotTwo).toBeTypeOf('function');
    expect(slotThree).toBeNull();
    slotOne?.();
    slotTwo?.();
  });
});
