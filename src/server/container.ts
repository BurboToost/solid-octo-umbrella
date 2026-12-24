import { createDatabase } from '@/db/client';
import { DrizzleRateLimitStore } from '@/db/rate-limit-store';
import { DrizzleVerificationRepository } from '@/db/verification-repository';
import { createSafeFetcher } from '@/lib/security/safe-fetch';
import { Semaphore } from '@/lib/security/semaphore';
import { loadConfig } from '@/server/config';
import type { VerificationHandlerDeps } from '@/server/verification/handler';
import {
  VERIFY_SEMAPHORE_LIMIT,
  createVerificationService,
  type VerificationService,
} from '@/server/verification/service';

interface VerificationContainer {
  service: VerificationService;
  appSecret: string;
}

let cached: VerificationContainer | undefined;

function getContainer(): VerificationContainer {
  if (!cached) {
    const config = loadConfig();
    const database = createDatabase(config.databaseUrl);
    const service = createVerificationService({
      repo: new DrizzleVerificationRepository(database),
      rateLimitStore: new DrizzleRateLimitStore(database),
      fetcher: createSafeFetcher(),
      semaphore: new Semaphore(VERIFY_SEMAPHORE_LIMIT),
      appSecret: config.appSecret,
    });
    cached = { service, appSecret: config.appSecret };
  }
  return cached;
}

export function getVerificationService(): VerificationService {
  return getContainer().service;
}

export function getVerificationHandlerDeps(): VerificationHandlerDeps {
  const container = getContainer();
  return { service: container.service, appSecret: container.appSecret };
}
