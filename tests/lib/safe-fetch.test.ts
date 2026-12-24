import { EventEmitter } from 'node:events';
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage } from 'node:http';
import type { RequestOptions as HttpsRequestOptions } from 'node:https';
import { Readable } from 'node:stream';
import { describe, expect, it, vi } from 'vitest';
import {
  SCANNER_USER_AGENT,
  SafeFetchError,
  classifyTransportError,
  createSafeFetcher,
  type DnsResolver,
  type SafeFetcher,
  type SafeTransport,
} from '@/lib/security/safe-fetch';

const PUBLIC_IPV4 = '93.184.216.34';

class FakeRequest extends EventEmitter {
  destroyed = false;
  writableEnded = false;
  endCount = 0;
  readonly destroy = vi.fn(() => {
    this.destroyed = true;
    return this;
  });
  readonly end = vi.fn(() => {
    this.writableEnded = true;
    this.endCount += 1;
    return this;
  });
}

class FakeSocket extends EventEmitter {
  connecting: boolean;

  constructor(connecting = true) {
    super();
    this.connecting = connecting;
  }
}

interface FakeResponseInit {
  status?: number;
  headers?: IncomingHttpHeaders;
  chunks?: Array<Buffer | string>;
  end?: boolean;
}

function createFakeResponse({
  status = 200,
  headers = {},
  chunks = [],
  end = true,
}: FakeResponseInit = {}): IncomingMessage {
  const stream = new Readable({ read() {} });
  Object.assign(stream, { statusCode: status, headers });
  queueMicrotask(() => {
    let index = 0;
    const step = () => {
      if (stream.destroyed) {
        return;
      }
      if (index < chunks.length) {
        const chunk = chunks[index];
        index += 1;
        stream.push(chunk);
        if (!stream.destroyed) {
          queueMicrotask(step);
        }
        return;
      }
      if (end) {
        stream.push(null);
      }
    };
    step();
  });
  return stream as unknown as IncomingMessage;
}

interface TransportCall {
  target: URL;
  options: HttpsRequestOptions;
  request: FakeRequest;
  respond: (response: IncomingMessage) => void;
}

type TransportHandler = (call: TransportCall) => void;

interface HarnessOptions {
  resolver?: DnsResolver;
  onRequest?: TransportHandler;
}

function createHarness({ resolver, onRequest }: HarnessOptions = {}) {
  const requests: TransportCall[] = [];
  const resolverCalls: string[] = [];
  const resolverFake: DnsResolver = async (hostname) => {
    resolverCalls.push(hostname);
    if (resolver) {
      return resolver(hostname);
    }
    return [PUBLIC_IPV4];
  };
  const transport: SafeTransport = (target, options, onResponse) => {
    const request = new FakeRequest();
    const call: TransportCall = {
      target,
      options,
      request,
      respond: (response) => onResponse(response),
    };
    requests.push(call);
    queueMicrotask(() => {
      if (onRequest) {
        onRequest(call);
      } else {
        call.respond(createFakeResponse());
      }
    });
    return request as unknown as ClientRequest;
  };
  const fetcher: SafeFetcher = createSafeFetcher({ resolver: resolverFake, transport });
  return { fetcher, requests, resolverCalls };
}

function readLookupList(
  lookup: NonNullable<HttpsRequestOptions['lookup']>,
  hostname: string,
): Promise<{ error: Error | null; list: unknown }> {
  return new Promise((resolve, reject) => {
    lookup(hostname, { all: true }, (error, list) => {
      try {
        resolve({ error: error ?? null, list });
      } catch (assertionError) {
        reject(assertionError);
      }
    });
  });
}

function readLookupSingle(
  lookup: NonNullable<HttpsRequestOptions['lookup']>,
  hostname: string,
): Promise<{ error: Error | null; address: unknown; family: unknown }> {
  return new Promise((resolve, reject) => {
    lookup(hostname, {}, (error, address, family) => {
      try {
        resolve({ error: error ?? null, address, family });
      } catch (assertionError) {
        reject(assertionError);
      }
    });
  });
}

describe('exports and error type', () => {
  it('uses the exact scanner user agent', () => {
    expect(SCANNER_USER_AGENT).toBe(
      'SolidOctoUmbrellaBot/0.1 (authorized ownership verification)',
    );
  });

  it('creates a SafeFetchError carrying a code and plain message', () => {
    const error = new SafeFetchError('blocked_address');
    expect(error).toBeInstanceOf(Error);
    expect(error).toBeInstanceOf(SafeFetchError);
    expect(error.name).toBe('SafeFetchError');
    expect(error.code).toBe('blocked_address');
    expect(error.message.length).toBeGreaterThan(0);
  });
});

describe('request construction', () => {
  it('sends strict TLS options, Host, User-Agent, and a validated-only lookup', async () => {
    const { fetcher, requests, resolverCalls } = createHarness();
    const result = await fetcher('https://example.com/', { maxBytes: 1024 });

    expect(result).toEqual({
      status: 200,
      headers: {},
      body: Buffer.alloc(0),
      url: 'https://example.com/',
      truncated: false,
    });
    expect(requests).toHaveLength(1);
    expect(resolverCalls).toEqual(['example.com']);

    const { target, options, request } = requests[0];
    expect(target.href).toBe('https://example.com/');
    expect(options.method).toBe('GET');
    expect(options.rejectUnauthorized).toBe(true);
    expect(options.agent).toBe(false);
    expect(options.servername).toBe('example.com');
    expect(options.headers).toMatchObject({
      Accept: '*/*',
      Host: 'example.com',
      'User-Agent': SCANNER_USER_AGENT,
    });
    expect(request.endCount).toBe(1);

    const allForm = await readLookupList(options.lookup!, 'example.com');
    expect(allForm.error).toBeNull();
    expect(allForm.list).toEqual([{ address: PUBLIC_IPV4, family: 4 }]);

    const singleForm = await readLookupSingle(options.lookup!, 'example.com');
    expect(singleForm.error).toBeNull();
    expect(singleForm.address).toBe(PUBLIC_IPV4);
    expect(singleForm.family).toBe(4);

    const otherHostname = await readLookupList(options.lookup!, 'attacker.example');
    expect(otherHostname.error).toBeNull();
    expect(otherHostname.list).toEqual([{ address: PUBLIC_IPV4, family: 4 }]);

    // The custom lookup always returns the validated address; it never re-resolves.
    expect(resolverCalls).toEqual(['example.com']);
  });

  it('merges custom headers without letting Host or User-Agent be overridden', async () => {
    const { fetcher, requests } = createHarness();
    await fetcher('https://example.com/x', {
      maxBytes: 64,
      method: 'HEAD',
      headers: {
        Accept: 'text/plain',
        'X-Custom': 'yes',
        Host: 'evil.example',
        'User-Agent': 'FakeAgent/1.0',
      },
    });

    const { options } = requests[0];
    expect(options.method).toBe('HEAD');
    expect(options.headers).toMatchObject({
      Accept: 'text/plain',
      'X-Custom': 'yes',
      Host: 'example.com',
      'User-Agent': SCANNER_USER_AGENT,
    });
  });

  it('returns an empty body for HEAD responses even when data arrives', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ status: 204, chunks: [Buffer.from('ignored body')] }));
      },
    });
    const result = await fetcher('https://example.com/', { maxBytes: 4, method: 'HEAD' });
    expect(result.status).toBe(204);
    expect(result.body).toEqual(Buffer.alloc(0));
    expect(result.truncated).toBe(false);
  });

  it('uses http targets without SNI while keeping strict options', async () => {
    const { fetcher, requests } = createHarness();
    await fetcher('http://example.com/check', { maxBytes: 1024 });

    const { target, options } = requests[0];
    expect(target.protocol).toBe('http:');
    expect(options.servername).toBeUndefined();
    expect(options.rejectUnauthorized).toBe(true);
    expect(options.agent).toBe(false);
    expect(options.headers).toMatchObject({
      Host: 'example.com',
      'User-Agent': SCANNER_USER_AGENT,
    });
  });

  it('uses a public IPv4 literal without DNS and without SNI', async () => {
    const { fetcher, requests, resolverCalls } = createHarness();
    await fetcher('https://93.184.216.34/verify.txt', { maxBytes: 64 });

    expect(resolverCalls).toEqual([]);
    const { target, options } = requests[0];
    expect(target.pathname).toBe('/verify.txt');
    expect(options.servername).toBeUndefined();
    expect(options.headers).toMatchObject({ Host: '93.184.216.34' });

    const allForm = await readLookupList(options.lookup!, '93.184.216.34');
    expect(allForm.error).toBeNull();
    expect(allForm.list).toEqual([{ address: '93.184.216.34', family: 4 }]);
  });

  it('uses a public IPv6 literal without DNS and reports family 6', async () => {
    const { fetcher, requests, resolverCalls } = createHarness();
    await fetcher('https://[2606:4700:4700::1111]/verify.txt', { maxBytes: 64 });

    expect(resolverCalls).toEqual([]);
    const { options } = requests[0];
    expect(options.servername).toBeUndefined();
    expect(options.headers).toMatchObject({ Host: '[2606:4700:4700::1111]' });

    const allForm = await readLookupList(options.lookup!, '[2606:4700:4700::1111]');
    expect(allForm.error).toBeNull();
    expect(allForm.list).toEqual([{ address: '2606:4700:4700::1111', family: 6 }]);
  });

  it('reports family 6 for a public IPv6 DNS answer', async () => {
    const { fetcher, requests } = createHarness({
      resolver: async () => ['2606:2800:220:1:248:1893:25c8:1946'],
    });
    await fetcher('https://example.com/', { maxBytes: 64 });

    const singleForm = await readLookupSingle(requests[0].options.lookup!, 'example.com');
    expect(singleForm.error).toBeNull();
    expect(singleForm.address).toBe('2606:2800:220:1:248:1893:25c8:1946');
    expect(singleForm.family).toBe(6);
  });
});

describe('target validation', () => {
  it.each([
    '127.0.0.1',
    '169.254.169.254',
    '10.0.0.5',
    '192.168.1.10',
    '100.64.0.1',
    '::1',
    '::ffff:127.0.0.1',
    'fe80::1',
  ])('rejects non-public DNS answer %s before transport', async (address) => {
    const { fetcher, requests } = createHarness({ resolver: async () => [address] });
    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'blocked_address',
    });
    expect(requests).toHaveLength(0);
  });

  it('rejects mixed public and private DNS answers before transport', async () => {
    const { fetcher, requests, resolverCalls } = createHarness({
      resolver: async () => [PUBLIC_IPV4, '10.0.0.5'],
    });
    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'blocked_address',
    });
    expect(requests).toHaveLength(0);
    expect(resolverCalls).toEqual(['example.com']);
  });

  it('rejects an empty DNS answer with dns_error', async () => {
    const { fetcher, requests } = createHarness({ resolver: async () => [] });
    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'dns_error',
    });
    expect(requests).toHaveLength(0);
  });

  it('rejects resolver failures with dns_error', async () => {
    const { fetcher, requests } = createHarness({
      resolver: async () => {
        throw new Error('DNS down');
      },
    });
    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'dns_error',
    });
    expect(requests).toHaveLength(0);
  });

  it.each([
    '',
    'not a url',
    'ftp://example.com/',
    'https://user:pass@example.com/',
    'https://user@example.com/',
    'https://example.com:8443/',
    'http://example.com:443/',
    'http://localhost/',
    'https://app.localhost/',
    'https://example.com./',
    'http://127.0.0.1/',
    'http://[::1]/',
    'http://[::ffff:127.0.0.1]/',
    'http://169.254.169.254/latest/meta-data/',
    'http://2130706433/',
    'http://0x7f000001/',
  ])('rejects invalid input %s with invalid_url before DNS or transport', async (raw) => {
    const { fetcher, requests, resolverCalls } = createHarness();
    await expect(fetcher(raw, { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'invalid_url',
    });
    expect(resolverCalls).toEqual([]);
    expect(requests).toHaveLength(0);
  });
});

describe('redirects', () => {
  it('returns a 3xx response without following in manual mode (default)', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        respond(
          createFakeResponse({
            status: 302,
            headers: { location: '/next' },
            chunks: [Buffer.from('moved')],
          }),
        );
      },
    });

    const result = await fetcher('https://example.com/start', { maxBytes: 1024 });
    expect(result.status).toBe(302);
    expect(result.headers).toMatchObject({ location: '/next' });
    expect(result.body).toEqual(Buffer.from('moved'));
    expect(result.url).toBe('https://example.com/start');
    expect(requests).toHaveLength(1);
  });

  it('returns a 3xx response without following when redirect is explicitly manual', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ status: 301, headers: { location: '/next' } }));
      },
    });

    const result = await fetcher('https://example.com/start', {
      maxBytes: 1024,
      redirect: 'manual',
    });
    expect(result.status).toBe(301);
    expect(requests).toHaveLength(1);
  });

  it('follows a same-origin relative redirect and resolves DNS again', async () => {
    const { fetcher, requests, resolverCalls } = createHarness({
      onRequest: ({ target, respond }) => {
        if (target.pathname === '/start') {
          respond(createFakeResponse({ status: 302, headers: { location: '/next' } }));
        } else {
          respond(createFakeResponse({ status: 200, chunks: [Buffer.from('final')] }));
        }
      },
    });

    const result = await fetcher('https://example.com/start', {
      maxBytes: 1024,
      redirect: 'follow',
    });

    expect(result).toEqual({
      status: 200,
      headers: {},
      body: Buffer.from('final'),
      url: 'https://example.com/next',
      truncated: false,
    });
    expect(requests.map((call) => call.target.href)).toEqual([
      'https://example.com/start',
      'https://example.com/next',
    ]);
    expect(resolverCalls).toEqual(['example.com', 'example.com']);
    expect(requests[1].options.headers).toMatchObject({
      Host: 'example.com',
      'User-Agent': SCANNER_USER_AGENT,
    });
  });

  it('resolves a relative Location against the current request URL', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ target, respond }) => {
        if (target.pathname === '/docs/page') {
          respond(createFakeResponse({ status: 302, headers: { location: 'next' } }));
        } else {
          respond(createFakeResponse({ status: 200 }));
        }
      },
    });

    const result = await fetcher('https://example.com/docs/page', {
      maxBytes: 1024,
      redirect: 'follow',
    });
    expect(result.url).toBe('https://example.com/docs/next');
    expect(requests[1].target.href).toBe('https://example.com/docs/next');
  });

  it.each([301, 302, 303, 307, 308])('follows redirect status %i', async (status) => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ target, respond }) => {
        if (target.pathname === '/start') {
          respond(createFakeResponse({ status, headers: { location: '/next' } }));
        } else {
          respond(createFakeResponse({ status: 200 }));
        }
      },
    });

    const result = await fetcher('https://example.com/start', {
      maxBytes: 1024,
      redirect: 'follow',
    });
    expect(result.status).toBe(200);
    expect(result.url).toBe('https://example.com/next');
    expect(requests).toHaveLength(2);
  });

  it.each([300, 304])('does not follow redirect-like status %i in follow mode', async (status) => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ status, headers: { location: '/next' } }));
      },
    });

    const result = await fetcher('https://example.com/start', {
      maxBytes: 1024,
      redirect: 'follow',
    });
    expect(result.status).toBe(status);
    expect(requests).toHaveLength(1);
  });

  it('rejects a cross-origin redirect without calling transport again', async () => {
    const { fetcher, requests, resolverCalls } = createHarness({
      onRequest: ({ respond }) => {
        respond(
          createFakeResponse({
            status: 302,
            headers: { location: 'https://other.example/' },
          }),
        );
      },
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, redirect: 'follow' }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'cross_origin_redirect' });
    expect(requests).toHaveLength(1);
    expect(resolverCalls).toEqual(['example.com']);
  });

  it('rejects a cross-origin redirect to a private literal before further DNS or transport', async () => {
    const { fetcher, requests, resolverCalls } = createHarness({
      onRequest: ({ respond }) => {
        respond(
          createFakeResponse({
            status: 302,
            headers: { location: 'https://127.0.0.1/secret' },
          }),
        );
      },
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, redirect: 'follow' }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'cross_origin_redirect' });
    expect(requests).toHaveLength(1);
    expect(resolverCalls).toEqual(['example.com']);
  });

  it('rejects a same-origin redirect whose DNS answer becomes private', async () => {
    const answers: string[][] = [[PUBLIC_IPV4], ['10.0.0.1']];
    const resolver: DnsResolver = async () => answers.shift() ?? [];
    const { fetcher, requests, resolverCalls } = createHarness({
      resolver,
      onRequest: ({ respond }) => {
        respond(
          createFakeResponse({
            status: 302,
            headers: { location: 'https://private.example/next' },
          }),
        );
      },
    });

    await expect(
      fetcher('https://private.example/start', { maxBytes: 1024, redirect: 'follow' }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'blocked_address' });
    expect(resolverCalls).toEqual(['private.example', 'private.example']);
    expect(requests).toHaveLength(1);
  });

  it('rejects a same-origin redirect whose DNS answer mixes public and private addresses', async () => {
    const answers: string[][] = [[PUBLIC_IPV4], [PUBLIC_IPV4, '10.0.0.5']];
    const resolver: DnsResolver = async () => answers.shift() ?? [];
    const { fetcher, requests, resolverCalls } = createHarness({
      resolver,
      onRequest: ({ respond }) => {
        respond(
          createFakeResponse({
            status: 302,
            headers: { location: 'https://private.example/next' },
          }),
        );
      },
    });

    await expect(
      fetcher('https://private.example/start', { maxBytes: 1024, redirect: 'follow' }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'blocked_address' });
    expect(resolverCalls).toEqual(['private.example', 'private.example']);
    expect(requests).toHaveLength(1);
  });

  it('rejects a redirect without a Location header in follow mode', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ status: 302 }));
      },
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, redirect: 'follow' }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'invalid_url' });
    expect(requests).toHaveLength(1);
  });

  it('rejects an unparseable Location header in follow mode', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ status: 302, headers: { location: 'http://[' } }));
      },
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, redirect: 'follow' }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'invalid_url' });
    expect(requests).toHaveLength(1);
  });

  it('revalidates redirect targets and rejects credential-bearing Locations', async () => {
    const { fetcher, requests, resolverCalls } = createHarness({
      onRequest: ({ respond }) => {
        respond(
          createFakeResponse({
            status: 302,
            headers: { location: 'https://user:pass@example.com/next' },
          }),
        );
      },
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, redirect: 'follow' }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'invalid_url' });
    expect(requests).toHaveLength(1);
    expect(resolverCalls).toEqual(['example.com']);
  });

  it('rejects after maxRedirects redirects are exceeded', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ status: 302, headers: { location: '/next' } }));
      },
    });

    await expect(
      fetcher('https://example.com/start', {
        maxBytes: 1024,
        redirect: 'follow',
        maxRedirects: 1,
      }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'too_many_redirects' });
    expect(requests).toHaveLength(2);
  });

  it('rejects the first redirect when maxRedirects is 0', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ status: 302, headers: { location: '/next' } }));
      },
    });

    await expect(
      fetcher('https://example.com/start', {
        maxBytes: 1024,
        redirect: 'follow',
        maxRedirects: 0,
      }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'too_many_redirects' });
    expect(requests).toHaveLength(1);
  });

  it('follows at most 5 redirects by default', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ status: 302, headers: { location: '/loop' } }));
      },
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, redirect: 'follow' }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'too_many_redirects' });
    expect(requests).toHaveLength(6);
  });
});

describe('response body cap', () => {
  it('rejects a body larger than maxBytes and destroys the request and response', async () => {
    const responses: IncomingMessage[] = [];
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        const response = createFakeResponse({
          chunks: [Buffer.alloc(600, 0x61), Buffer.alloc(600, 0x62)],
        });
        responses.push(response);
        respond(response);
      },
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'response_too_large',
    });
    expect(requests[0].request.destroyed).toBe(true);
    expect(responses[0].destroyed).toBe(true);
  });

  it('rejects a single chunk larger than maxBytes', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ chunks: [Buffer.alloc(1025, 0x61)] }));
      },
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      code: 'response_too_large',
    });
  });

  it('resolves a body of exactly maxBytes', async () => {
    const body = Buffer.concat([Buffer.alloc(512, 0x61), Buffer.alloc(512, 0x62)]);
    const { fetcher } = createHarness({
      onRequest: ({ respond }) => {
        respond(createFakeResponse({ chunks: [body.subarray(0, 512), body.subarray(512)] }));
      },
    });

    const result = await fetcher('https://example.com/', { maxBytes: 1024 });
    expect(result.body).toEqual(body);
    expect(result.truncated).toBe(false);
  });

  it('accepts an empty body', async () => {
    const { fetcher } = createHarness();
    const result = await fetcher('https://example.com/', { maxBytes: 0 });
    expect(result.body).toEqual(Buffer.alloc(0));
    expect(result.status).toBe(200);
  });
});

describe('timeouts', () => {
  it('rejects with timeout when no response arrives before timeoutMs', async () => {
    const { fetcher, requests } = createHarness({ onRequest: () => {} });
    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, timeoutMs: 25 }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'timeout' });
    expect(requests[0].request.destroyed).toBe(true);
  });

  it('rejects with timeout when a response body stalls before end', async () => {
    const responses: IncomingMessage[] = [];
    const { fetcher, requests } = createHarness({
      onRequest: ({ respond }) => {
        const response = createFakeResponse({
          chunks: [Buffer.from('partial')],
          end: false,
        });
        responses.push(response);
        respond(response);
      },
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, timeoutMs: 25 }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'timeout' });
    expect(requests[0].request.destroyed).toBe(true);
    expect(responses[0].destroyed).toBe(true);
  });

  it('starts a connect timeout on a connecting socket and keeps it after TCP connect for https', async () => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ request }) => {
        const socket = new FakeSocket(true);
        request.emit('socket', socket);
        queueMicrotask(() => socket.emit('connect'));
      },
    });

    await expect(
      fetcher('https://example.com/', {
        maxBytes: 1024,
        timeoutMs: 1000,
        connectTimeoutMs: 25,
      }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'timeout' });
    expect(requests[0].request.destroyed).toBe(true);
  });

  it('clears the connect timeout on secureConnect for https', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ request, respond }) => {
        const socket = new FakeSocket(true);
        request.emit('socket', socket);
        setTimeout(() => {
          socket.emit('connect');
          socket.emit('secureConnect');
        }, 5);
        setTimeout(() => respond(createFakeResponse({ status: 200 })), 45);
      },
    });

    const result = await fetcher('https://example.com/', {
      maxBytes: 1024,
      timeoutMs: 500,
      connectTimeoutMs: 20,
    });
    expect(result.status).toBe(200);
  });

  it('clears the connect timeout on connect for http', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ request, respond }) => {
        const socket = new FakeSocket(true);
        request.emit('socket', socket);
        setTimeout(() => socket.emit('connect'), 5);
        setTimeout(() => respond(createFakeResponse({ status: 200 })), 45);
      },
    });

    const result = await fetcher('http://example.com/', {
      maxBytes: 1024,
      timeoutMs: 500,
      connectTimeoutMs: 20,
    });
    expect(result.status).toBe(200);
  });

  it('does not start a connect timeout for an already-connected socket', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ request, respond }) => {
        request.emit('socket', new FakeSocket(false));
        setTimeout(() => respond(createFakeResponse({ status: 200 })), 40);
      },
    });

    const result = await fetcher('https://example.com/', {
      maxBytes: 1024,
      timeoutMs: 500,
      connectTimeoutMs: 15,
    });
    expect(result.status).toBe(200);
  });

  it('bounds DNS resolution by timeoutMs and rejects without calling transport when the resolver never settles', async () => {
    const { fetcher, requests } = createHarness({
      resolver: () => new Promise<string[]>(() => {}),
      onRequest: () => {},
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, timeoutMs: 30 }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'timeout' });
    expect(requests).toHaveLength(0);
  });

  it('ignores a resolver that resolves after the hop timeout and never calls transport', async () => {
    let resolveLate: ((addresses: string[]) => void) | undefined;
    const late = new Promise<string[]>((resolve) => {
      resolveLate = resolve;
    });
    const { fetcher, requests } = createHarness({
      resolver: () => late,
      onRequest: () => {},
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, timeoutMs: 30 }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'timeout' });
    resolveLate?.([PUBLIC_IPV4]);
    await new Promise((resolve) => setTimeout(resolve, 15));
    expect(requests).toHaveLength(0);
  });

  it('ignores a resolver that rejects after the hop timeout without an unhandled rejection', async () => {
    let rejectLate: ((error: Error) => void) | undefined;
    const late = new Promise<string[]>((_resolve, reject) => {
      rejectLate = reject;
    });
    const { fetcher, requests } = createHarness({
      resolver: () => late,
      onRequest: () => {},
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, timeoutMs: 30 }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'timeout' });
    rejectLate?.(new Error('late DNS failure'));
    await new Promise((resolve) => setTimeout(resolve, 15));
    expect(requests).toHaveLength(0);
  });

  it('counts DNS time against the same hop budget as the transport request', async () => {
    const { fetcher, requests } = createHarness({
      resolver: async () => {
        await new Promise((resolve) => setTimeout(resolve, 40));
        return [PUBLIC_IPV4];
      },
      onRequest: ({ respond }) => {
        setTimeout(() => respond(createFakeResponse({ status: 200 })), 50);
      },
    });

    await expect(
      fetcher('https://example.com/', { maxBytes: 1024, timeoutMs: 80 }),
    ).rejects.toMatchObject({ name: 'SafeFetchError', code: 'timeout' });
    expect(requests).toHaveLength(1);
    await new Promise((resolve) => setTimeout(resolve, 25));
  });

  it('succeeds when DNS and the response both fit inside the hop budget', async () => {
    const { fetcher, requests } = createHarness({
      resolver: async () => {
        await new Promise((resolve) => setTimeout(resolve, 10));
        return [PUBLIC_IPV4];
      },
      onRequest: ({ respond }) => {
        setTimeout(() => respond(createFakeResponse({ status: 200 })), 10);
      },
    });

    const result = await fetcher('https://example.com/', {
      maxBytes: 1024,
      timeoutMs: 200,
    });
    expect(result.status).toBe(200);
    expect(requests).toHaveLength(1);
  });
});

describe('error classification', () => {
  it.each([
    'ERR_TLS_CERT_ALTNAME_INVALID',
    'ERR_SSL_UNEXPECTED_EOF',
    'DEPTH_ZERO_SELF_SIGNED_CERT',
    'SELF_SIGNED_CERT_IN_CHAIN',
    'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
    'CERT_HAS_EXPIRED',
    'CERT_NOT_YET_VALID',
  ])('maps transport error %s to tls_error', async (code) => {
    const { fetcher, requests } = createHarness({
      onRequest: ({ request }) => {
        request.emit('error', Object.assign(new Error('transport failure'), { code }));
      },
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'tls_error',
    });
    expect(requests[0].request.destroyed).toBe(true);
  });

  it.each([
    ['ENOTFOUND', 'dns_error'],
    ['EAI_AGAIN', 'dns_error'],
    ['ETIMEDOUT', 'timeout'],
    ['ECONNRESET', 'network_error'],
    ['ECONNREFUSED', 'network_error'],
    ['ERR_SOCKET_CLOSED', 'network_error'],
  ])('maps transport error %s to %s', async (code, expectedCode) => {
    const { fetcher } = createHarness({
      onRequest: ({ request }) => {
        request.emit('error', Object.assign(new Error('transport failure'), { code }));
      },
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: expectedCode,
    });
  });

  it('maps a code-less transport error to network_error', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ request }) => {
        request.emit('error', new Error('socket hang up'));
      },
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'network_error',
    });
  });

  it('maps a response stream error to network_error', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ respond }) => {
        const response = createFakeResponse({ status: 200, chunks: [], end: false });
        respond(response);
        queueMicrotask(() => {
          response.emit('error', Object.assign(new Error('reset'), { code: 'ECONNRESET' }));
        });
      },
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'network_error',
    });
  });

  it('maps a premature response close to network_error', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ respond }) => {
        const response = createFakeResponse({ status: 200, chunks: [], end: false });
        respond(response);
        queueMicrotask(() => response.emit('close'));
      },
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'network_error',
    });
  });

  it('classifies a synchronous transport throw', async () => {
    const transport: SafeTransport = () => {
      throw Object.assign(new Error('tls failure'), {
        code: 'DEPTH_ZERO_SELF_SIGNED_CERT',
      });
    };
    const fetcher = createSafeFetcher({
      resolver: async () => [PUBLIC_IPV4],
      transport,
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      name: 'SafeFetchError',
      code: 'tls_error',
    });
  });

  it('classifies unknown and non-object errors as network_error', () => {
    expect(classifyTransportError(new Error('x'))).toBe('network_error');
    expect(classifyTransportError('nope')).toBe('network_error');
    expect(classifyTransportError(undefined)).toBe('network_error');
    expect(classifyTransportError({ code: 'ERR_TLS_BAD' })).toBe('tls_error');
    expect(classifyTransportError({ code: 'ETIMEDOUT' })).toBe('timeout');
    expect(classifyTransportError({ code: 'ENOTFOUND' })).toBe('dns_error');
  });
});

describe('settlement safety', () => {
  it('ignores a late transport error after the response has resolved', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ request, respond }) => {
        respond(createFakeResponse({ status: 200, chunks: [Buffer.from('ok')] }));
        setTimeout(() => {
          request.emit('error', Object.assign(new Error('late'), { code: 'ECONNRESET' }));
        }, 10);
      },
    });

    const result = await fetcher('https://example.com/', { maxBytes: 1024 });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(result.status).toBe(200);
    expect(result.body).toEqual(Buffer.from('ok'));
  });

  it('ignores duplicate transport errors and only rejects once', async () => {
    const { fetcher } = createHarness({
      onRequest: ({ request, respond }) => {
        request.emit('error', Object.assign(new Error('first'), { code: 'ECONNRESET' }));
        request.emit(
          'error',
          Object.assign(new Error('second'), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' }),
        );
        respond(createFakeResponse({ status: 200 }));
      },
    });

    await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({
      code: 'network_error',
    });
    await new Promise((resolve) => setTimeout(resolve, 5));
  });
});
