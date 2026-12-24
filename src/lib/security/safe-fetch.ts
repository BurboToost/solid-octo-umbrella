import { lookup as dnsLookup } from 'node:dns/promises';
import http, {
  type ClientRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
} from 'node:http';
import https, { type RequestOptions as HttpsRequestOptions } from 'node:https';
import { isIP, type Socket } from 'node:net';
import { isPublicAddress } from './ip';
import { OriginValidationError, validateFetchUrl } from './origin';

export const SCANNER_USER_AGENT =
  'SolidOctoUmbrellaBot/0.1 (authorized ownership verification)';

export type SafeFetchErrorCode =
  | 'invalid_url'
  | 'blocked_address'
  | 'dns_error'
  | 'timeout'
  | 'network_error'
  | 'tls_error'
  | 'too_many_redirects'
  | 'cross_origin_redirect'
  | 'response_too_large';

const SAFE_FETCH_ERROR_MESSAGES: Record<SafeFetchErrorCode, string> = {
  invalid_url: 'The address is not a valid public website address.',
  blocked_address: 'The address points to a local or private host.',
  dns_error: 'The website address could not be resolved.',
  timeout: 'The website did not respond in time.',
  network_error: 'The website could not be reached.',
  tls_error: 'The website did not present a valid TLS certificate.',
  too_many_redirects: 'The website redirected too many times.',
  cross_origin_redirect: 'The website redirected to a different origin.',
  response_too_large: 'The website response was too large.',
};

export class SafeFetchError extends Error {
  readonly code: SafeFetchErrorCode;

  constructor(code: SafeFetchErrorCode) {
    super(SAFE_FETCH_ERROR_MESSAGES[code]);
    this.name = 'SafeFetchError';
    this.code = code;
  }
}

export interface SafeFetchOptions {
  maxBytes: number;
  method?: 'GET' | 'HEAD';
  headers?: Record<string, string>;
  timeoutMs?: number;
  connectTimeoutMs?: number;
  redirect?: 'manual' | 'follow';
  maxRedirects?: number;
}

export interface SafeFetchResult {
  status: number;
  headers: IncomingHttpHeaders;
  body: Buffer;
  url: string;
  truncated: false;
}

export type SafeFetcher = (url: string, options: SafeFetchOptions) => Promise<SafeFetchResult>;

export type DnsResolver = (hostname: string) => Promise<string[]>;

export type SafeTransport = (
  target: URL,
  options: HttpsRequestOptions,
  onResponse: (res: IncomingMessage) => void,
) => ClientRequest;

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_REDIRECTS = 5;

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

const TLS_CERTIFICATE_ERROR_CODES = new Set([
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
]);

const defaultResolver: DnsResolver = async (hostname) => {
  const results = await dnsLookup(hostname, { all: true, verbatim: true });
  return results.map((result) => result.address);
};

const defaultTransport: SafeTransport = (target, options, onResponse) => {
  if (target.protocol === 'https:') {
    return https.request(target, options, onResponse);
  }
  return http.request(target, options, onResponse);
};

interface ResolvedFetchOptions {
  maxBytes: number;
  method: 'GET' | 'HEAD';
  headers?: Record<string, string>;
  timeoutMs: number;
  connectTimeoutMs: number;
  redirect: 'manual' | 'follow';
  maxRedirects: number;
}

type LookupFunction = NonNullable<HttpsRequestOptions['lookup']>;

function stripBrackets(hostname: string): string {
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

function isIpLiteral(hostname: string): boolean {
  return isIP(stripBrackets(hostname)) !== 0;
}

function addressFamily(address: string): 4 | 6 {
  return isIP(address) === 6 ? 6 : 4;
}

export function classifyTransportError(error: unknown): SafeFetchErrorCode {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? (error as { code?: unknown }).code
      : undefined;
  if (typeof code !== 'string') {
    return 'network_error';
  }
  if (
    code.startsWith('ERR_TLS_') ||
    code.startsWith('ERR_SSL_') ||
    TLS_CERTIFICATE_ERROR_CODES.has(code)
  ) {
    return 'tls_error';
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return 'dns_error';
  }
  if (code === 'ETIMEDOUT') {
    return 'timeout';
  }
  return 'network_error';
}

function createLookup(address: string, family: 4 | 6): LookupFunction {
  return (_hostname, lookupOptions, callback) => {
    // Never re-resolve: always hand back only the address validated for this hop.
    if (lookupOptions?.all === true) {
      callback(null, [{ address, family }]);
    } else {
      callback(null, address, family);
    }
  };
}

function parseFetchUrl(raw: string): URL {
  try {
    return validateFetchUrl(raw);
  } catch (error) {
    if (error instanceof OriginValidationError) {
      throw new SafeFetchError('invalid_url');
    }
    throw error;
  }
}

function resolveWithinTimeout(
  resolver: DnsResolver,
  hostname: string,
  timeoutMs: number,
): Promise<string[]> {
  return new Promise<string[]>((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const finish = (action: () => void) => {
      if (settled) {
        return;
      }
      settled = true;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      action();
    };

    if (timeoutMs <= 0) {
      settled = true;
      reject(new SafeFetchError('timeout'));
      return;
    }

    timer = setTimeout(() => {
      finish(() => reject(new SafeFetchError('timeout')));
    }, timeoutMs);

    let pending: Promise<string[]>;
    try {
      pending = Promise.resolve(resolver(hostname));
    } catch {
      finish(() => reject(new SafeFetchError('dns_error')));
      return;
    }

    // Attach handlers immediately so a resolver that settles after the timeout
    // is ignored without becoming an unhandled rejection.
    pending.then(
      (addresses) => {
        finish(() => resolve(addresses));
      },
      () => {
        finish(() => reject(new SafeFetchError('dns_error')));
      },
    );
  });
}

async function resolveTarget(
  url: URL,
  resolver: DnsResolver,
  timeoutMs: number,
): Promise<{ address: string; family: 4 | 6 }> {
  const hostname = url.hostname;
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    throw new SafeFetchError('invalid_url');
  }

  if (isIpLiteral(hostname)) {
    const literal = stripBrackets(hostname);
    if (!isPublicAddress(literal)) {
      throw new SafeFetchError('invalid_url');
    }
    return { address: literal, family: addressFamily(literal) };
  }

  const addresses = await resolveWithinTimeout(resolver, hostname, timeoutMs);
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new SafeFetchError('dns_error');
  }
  if (addresses.some((address) => !isPublicAddress(address))) {
    throw new SafeFetchError('blocked_address');
  }

  const address = stripBrackets(addresses[0]);
  return { address, family: addressFamily(address) };
}

function performRequest(
  url: URL,
  address: string,
  family: 4 | 6,
  transport: SafeTransport,
  options: ResolvedFetchOptions,
  timeoutMs: number,
): Promise<SafeFetchResult> {
  const isHttps = url.protocol === 'https:';

  return new Promise<SafeFetchResult>((resolve, reject) => {
    let settled = false;
    let request: ClientRequest | undefined;
    let response: IncomingMessage | undefined;
    let totalTimer: ReturnType<typeof setTimeout> | undefined;
    let connectTimer: ReturnType<typeof setTimeout> | undefined;
    let activeSocket: Socket | undefined;
    let socketConnectHandler: (() => void) | undefined;
    let socketSecureConnectHandler: (() => void) | undefined;
    let detachResponse: (() => void) | undefined;

    const clearConnectTimer = () => {
      if (connectTimer !== undefined) {
        clearTimeout(connectTimer);
        connectTimer = undefined;
      }
    };

    const cleanup = () => {
      if (totalTimer !== undefined) {
        clearTimeout(totalTimer);
        totalTimer = undefined;
      }
      clearConnectTimer();
      if (request) {
        request.removeListener('socket', requestSocketHandler);
      }
      if (activeSocket) {
        if (socketConnectHandler) {
          activeSocket.removeListener('connect', socketConnectHandler);
        }
        if (socketSecureConnectHandler) {
          activeSocket.removeListener('secureConnect', socketSecureConnectHandler);
        }
      }
      if (detachResponse) {
        detachResponse();
        detachResponse = undefined;
      }
    };

    const destroyActive = () => {
      try {
        response?.destroy();
      } catch {
        // Ignore teardown errors; the fetch has already settled.
      }
      try {
        if (request && typeof request.destroy === 'function') {
          request.destroy();
        }
      } catch {
        // Ignore teardown errors; the fetch has already settled.
      }
    };

    const settleResolve = (result: SafeFetchResult) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(result);
    };

    const settleReject = (error: SafeFetchError) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      destroyActive();
      reject(error);
    };

    const fail = (code: SafeFetchErrorCode) => {
      settleReject(new SafeFetchError(code));
    };

    const failWith = (error: unknown) => {
      fail(classifyTransportError(error));
    };

    const handleResponse = (res: IncomingMessage) => {
      if (settled) {
        if (typeof res.destroy === 'function') {
          res.destroy();
        }
        return;
      }
      response = res;
      const status = res.statusCode ?? 0;
      const headers = res.headers;

      if (options.method === 'HEAD') {
        let ended = false;
        const onEnd = () => {
          ended = true;
          settleResolve({
            status,
            headers,
            body: Buffer.alloc(0),
            url: url.href,
            truncated: false,
          });
        };
        const onError = (error: unknown) => {
          failWith(error);
        };
        const onClose = () => {
          if (!ended) {
            fail('network_error');
          }
        };
        res.once('end', onEnd);
        res.once('error', onError);
        res.once('close', onClose);
        detachResponse = () => {
          res.removeListener('end', onEnd);
          res.removeListener('close', onClose);
        };
        res.resume();
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      let ended = false;

      const onData = (chunk: Buffer | string) => {
        if (settled) {
          return;
        }
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buffer.length;
        if (total > options.maxBytes) {
          fail('response_too_large');
          return;
        }
        chunks.push(buffer);
      };
      const onEnd = () => {
        ended = true;
        settleResolve({
          status,
          headers,
          body: Buffer.concat(chunks, total),
          url: url.href,
          truncated: false,
        });
      };
      const onError = (error: unknown) => {
        failWith(error);
      };
      const onClose = () => {
        if (!ended && !settled) {
          fail('network_error');
        }
      };

      res.on('data', onData);
      res.once('end', onEnd);
      res.once('error', onError);
      res.once('close', onClose);
      detachResponse = () => {
        res.removeListener('data', onData);
        res.removeListener('end', onEnd);
        res.removeListener('close', onClose);
      };
    };

    const handleRequestError = (error: unknown) => {
      failWith(error);
    };

    totalTimer = setTimeout(() => {
      fail('timeout');
    }, timeoutMs);

    const headers: Record<string, string> = {
      Accept: '*/*',
      ...options.headers,
      Host: url.host,
      'User-Agent': SCANNER_USER_AGENT,
    };

    const requestOptions: HttpsRequestOptions = {
      method: options.method,
      headers,
      rejectUnauthorized: true,
      agent: false,
      lookup: createLookup(address, family),
    };
    if (isHttps && !isIpLiteral(url.hostname)) {
      requestOptions.servername = url.hostname;
    }

    try {
      request = transport(url, requestOptions, handleResponse);
    } catch (error) {
      failWith(error);
      return;
    }

    if (settled) {
      return;
    }

    function requestSocketHandler(socket: Socket) {
      if (settled) {
        return;
      }
      activeSocket = socket;
      if (!socket.connecting) {
        return;
      }
      connectTimer = setTimeout(() => {
        fail('timeout');
      }, options.connectTimeoutMs);

      // For HTTPS the connect timeout covers the TLS handshake too, so only
      // secureConnect clears it; plain HTTP has no secureConnect event.
      socketConnectHandler = () => {
        if (!isHttps) {
          clearConnectTimer();
        }
      };
      socketSecureConnectHandler = () => {
        clearConnectTimer();
      };
      socket.once('connect', socketConnectHandler);
      socket.once('secureConnect', socketSecureConnectHandler);
    }

    // The error listener stays attached after settlement so a late socket
    // error (for example ECONNRESET caused by destroying a live request) is
    // swallowed instead of becoming an unhandled error event.
    request.on('error', handleRequestError);
    request.on('socket', requestSocketHandler);

    try {
      // ClientRequest is lazy until end() is called; custom transports may end
      // the request themselves, so only end it when still writable.
      if (typeof request.end === 'function' && !request.writableEnded) {
        request.end();
      }
    } catch (error) {
      failWith(error);
    }
  });
}

export function createSafeFetcher(
  deps: { resolver?: DnsResolver; transport?: SafeTransport } = {},
): SafeFetcher {
  const resolver = deps.resolver ?? defaultResolver;
  const transport = deps.transport ?? defaultTransport;

  return async (input, options) => {
    const resolvedOptions: ResolvedFetchOptions = {
      maxBytes: options.maxBytes,
      method: options.method ?? 'GET',
      headers: options.headers,
      timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      connectTimeoutMs: options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
      redirect: options.redirect ?? 'manual',
      maxRedirects: options.maxRedirects ?? DEFAULT_MAX_REDIRECTS,
    };

    let currentInput = input;
    let initialOrigin: string | undefined;
    let redirectCount = 0;

    for (;;) {
      const hopStartedAt = Date.now();
      const url = parseFetchUrl(currentInput);
      const initialForHop = initialOrigin ?? url.origin;
      initialOrigin = initialForHop;

      // timeoutMs covers the entire hop: DNS resolution plus the transport request.
      const dnsBudgetMs = resolvedOptions.timeoutMs - (Date.now() - hopStartedAt);
      const { address, family } = await resolveTarget(url, resolver, dnsBudgetMs);

      const remainingTimeoutMs = resolvedOptions.timeoutMs - (Date.now() - hopStartedAt);
      if (remainingTimeoutMs <= 0) {
        throw new SafeFetchError('timeout');
      }

      const result = await performRequest(
        url,
        address,
        family,
        transport,
        resolvedOptions,
        remainingTimeoutMs,
      );

      if (
        resolvedOptions.redirect !== 'follow' ||
        !REDIRECT_STATUS_CODES.has(result.status)
      ) {
        return result;
      }

      const locationHeader: string | string[] | undefined = result.headers.location;
      const location = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
      if (typeof location !== 'string' || location.trim().length === 0) {
        throw new SafeFetchError('invalid_url');
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(location, url);
      } catch {
        throw new SafeFetchError('invalid_url');
      }
      if (nextUrl.origin !== initialForHop) {
        throw new SafeFetchError('cross_origin_redirect');
      }
      if (redirectCount >= resolvedOptions.maxRedirects) {
        throw new SafeFetchError('too_many_redirects');
      }

      redirectCount += 1;
      currentInput = nextUrl.href;
    }
  };
}
