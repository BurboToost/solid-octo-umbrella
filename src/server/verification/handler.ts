import { z } from 'zod';
import { ORIGIN_ERROR_MESSAGES } from '@/lib/security/origin';
import type {
  ApiErrorBody,
  CheckVerificationResponse,
  PendingVerificationDto,
  VerifiedVerificationDto,
} from '@/lib/verification/api-types';
import { VERIFICATION_FAILURE_MESSAGES } from '@/lib/verification/messages';
import { VERIFY_FILE_PATH } from '@/lib/verification/token';
import { getClientIp, hashIp } from '@/server/request-ip';
import {
  SESSION_COOKIE_NAME,
  buildSessionCookie,
  generateSessionSecret,
  hashSessionSecret,
  isPlausibleSessionSecret,
  parseCookieHeader,
} from '@/server/session';
import type { VerificationService } from '@/server/verification/service';

export interface VerificationHandlerDeps {
  service: VerificationService;
  appSecret: string;
  newSessionSecret?: () => string;
}

const CREATE_REQUEST_SCHEMA = z
  .object({
    url: z.string().min(1).max(2048),
    startOver: z.boolean().optional(),
  })
  .strict();

const INVALID_REQUEST_MESSAGE =
  'Send a JSON object with a website "url" and an optional boolean "startOver" field.';
const NOT_FOUND_MESSAGE = 'Verification request not found.';
const EXPIRED_MESSAGE =
  'This verification request has expired. Start over to create a new one.';
const CHECK_IN_PROGRESS_MESSAGE =
  'A verification check is already in progress. Try again in a moment.';
const RATE_LIMITED_MESSAGE = 'Too many requests. Try again later.';
const BUSY_MESSAGE = 'Verification is busy right now. Try again in a moment.';

function json(body: unknown, status: number, extraHeaders?: HeadersInit): Response {
  const headers = new Headers(extraHeaders);
  headers.set('content-type', 'application/json; charset=utf-8');
  headers.set('cache-control', 'no-store');
  return new Response(JSON.stringify(body), { status, headers });
}

function sessionSecretFromRequest(request: Request): string | undefined {
  return parseCookieHeader(request.headers.get('cookie'), SESSION_COOKIE_NAME);
}

function successHeaders(newCookie: boolean, secret: string): HeadersInit | undefined {
  return newCookie ? { 'Set-Cookie': buildSessionCookie(secret) } : undefined;
}

function apiError(error: string, message: string, retryAfterSeconds?: number): ApiErrorBody {
  return retryAfterSeconds === undefined
    ? { error, message }
    : { error, message, retryAfterSeconds };
}

function rateLimitedResponse(retryAfterSeconds: number): Response {
  return json(apiError('rate_limited', RATE_LIMITED_MESSAGE, retryAfterSeconds), 429, {
    'Retry-After': String(retryAfterSeconds),
  });
}

export async function handleCreateVerification(
  request: Request,
  deps: VerificationHandlerDeps,
): Promise<Response> {
  let payload: unknown;
  try {
    payload = await request.json();
  } catch {
    return json(apiError('invalid_request', INVALID_REQUEST_MESSAGE), 400);
  }

  const parsed = CREATE_REQUEST_SCHEMA.safeParse(payload);
  if (!parsed.success) {
    return json(apiError('invalid_request', INVALID_REQUEST_MESSAGE), 400);
  }

  const existingSecret = sessionSecretFromRequest(request);
  let secret: string;
  let newCookie: boolean;
  if (isPlausibleSessionSecret(existingSecret)) {
    secret = existingSecret;
    newCookie = false;
  } else {
    secret = (deps.newSessionSecret ?? generateSessionSecret)();
    newCookie = true;
  }

  const result = await deps.service.create({
    url: parsed.data.url,
    sessionHash: hashSessionSecret(secret),
    ipHash: hashIp(deps.appSecret, getClientIp(request)),
    startOver: parsed.data.startOver,
  });

  switch (result.status) {
    case 'invalid_url':
      return json(
        apiError('invalid_url', ORIGIN_ERROR_MESSAGES[result.code]),
        400,
      );
    case 'rate_limited':
      return rateLimitedResponse(result.retryAfterSeconds);
    case 'verified': {
      const body: VerifiedVerificationDto = {
        id: result.record.id,
        status: 'verified',
        origin: result.record.origin,
        verifiedUntil: result.record.expiresAt.toISOString(),
      };
      return json(body, 200, successHeaders(newCookie, secret));
    }
    case 'pending': {
      const body: PendingVerificationDto = {
        id: result.record.id,
        status: 'pending',
        origin: result.record.origin,
        filePath: VERIFY_FILE_PATH,
        fileContent: result.fileContent,
        expiresAt: result.record.expiresAt.toISOString(),
      };
      return json(body, result.created ? 201 : 200, successHeaders(newCookie, secret));
    }
  }
}

export async function handleCheckVerification(
  request: Request,
  id: string,
  deps: VerificationHandlerDeps,
): Promise<Response> {
  const secret = sessionSecretFromRequest(request);
  if (!isPlausibleSessionSecret(secret)) {
    return json(apiError('not_found', NOT_FOUND_MESSAGE), 404);
  }

  const result = await deps.service.check({
    id,
    sessionHash: hashSessionSecret(secret),
    ipHash: hashIp(deps.appSecret, getClientIp(request)),
  });

  switch (result.status) {
    case 'verified': {
      const body: CheckVerificationResponse = {
        verified: true,
        id: result.record.id,
        origin: result.record.origin,
        verifiedUntil: result.record.expiresAt.toISOString(),
      };
      return json(body, 200);
    }
    case 'failed': {
      const body: CheckVerificationResponse = {
        verified: false,
        reason: result.reason,
        message: VERIFICATION_FAILURE_MESSAGES[result.reason],
      };
      return json(body, 200);
    }
    case 'not_found':
      return json(apiError('not_found', NOT_FOUND_MESSAGE), 404);
    case 'expired':
      return json(apiError('expired', EXPIRED_MESSAGE), 410);
    case 'in_progress':
      return json(apiError('check_in_progress', CHECK_IN_PROGRESS_MESSAGE), 409);
    case 'rate_limited':
      return rateLimitedResponse(result.retryAfterSeconds);
    case 'busy':
      return json(
        apiError('busy', BUSY_MESSAGE, result.retryAfterSeconds),
        503,
        { 'Retry-After': String(result.retryAfterSeconds) },
      );
  }
}
