# Foundation, Safe Fetching & Site Verification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the first working slice: a Next.js app for Railway Free + Neon where a visitor enters a public website address, publishes a verification file, and proves ownership through a browser-bound session.

**Architecture:** One Next.js App Router service. Route handlers are thin adapters over testable handlers (`Request -> Response`) and a verification service that depends on a repository, a rate-limit store, a semaphore, and a `SafeFetcher`. Every outbound fetch validates the URL, resolves DNS, rejects any non-public address, connects only to a validated IP while preserving the original host, caps time and bytes, and uses strict TLS. Neon Postgres stores verification records and rate-limit buckets through Drizzle's HTTP driver.

**Tech Stack:** Next.js App Router, TypeScript (strict), React, Tailwind CSS, Drizzle ORM with `@neondatabase/serverless`, Zod, `ipaddr.js`, Vitest, Testing Library, jsdom.

**Spec:** [docs/superpowers/specs/2026-12-24-website-vulnerability-scanner-design.md](../specs/2026-12-24-website-vulnerability-scanner-design.md)

## Global Constraints

- Brand: **Solid Octo Umbrella** (`solid-octo-umbrella`); use the full display name in page titles and headings. Protocol values (`site-scan-verify=`, `vscan_session`, `/.well-known/site-scan-verify.txt`) do not change.
- Node.js 22+ (`.nvmrc` = `22`, `package.json` `name` = `solid-octo-umbrella`, `engines.node` = `>=22`); npm only.
- One Next.js service; no Redis, cron, queues, or paid services. Database access uses the Neon HTTP driver; never read env or open a DB connection at module import, so `npm run build` works without a live database.
- Config comes from `DATABASE_URL` (postgres URL) and `APP_SECRET` (at least 32 characters). Never commit a real `.env*` file; commit `.env.example` only.
- Pending verification TTL 24 h; verified session TTL 30 days; verification file path `/.well-known/site-scan-verify.txt`; file content `site-scan-verify=<token>`; body limit 1 KB; HTTP 200 only; no redirects.
- Cookie `vscan_session`: `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`. Session secrets and report tokens are 32 random bytes, base64url; the database stores only SHA-256 hashes of session secrets.
- Verification token is public and derived, never stored raw: `HMAC-SHA256(APP_SECRET, "verify:" + challengeId)`, base64url.
- Verification limits: 10 new challenges/hour/IP; 10 checks/hour/challenge; 30 checks/hour/IP; one in-flight check per challenge; two verification fetches globally at once. Failed checks count; 429 responses include `Retry-After`. IPs are stored only as HMAC hashes with `APP_SECRET`.
- TLS validation is never disabled. No proxy env vars, no fake User-Agent, no cross-origin redirect following, no requests to private/loopback/link-local/CGNAT/multicast/unspecified/cloud-metadata addresses.
- Never log or store secrets, cookie values, raw IPs, or verification-file contents. Error messages must not echo response bodies or config values.
- UI copy is plain, calm English; root metadata is `robots: { index: false, follow: false }`; every response sends `Referrer-Policy: no-referrer`.

## Review Focus

These inputs/failure modes are implied by the spec and likely to break safety or trust; each has a test in the task noted.

1. **DNS returns a mix of public and private addresses, or a same-origin redirect resolves to a private address** — reject before connecting (`tests/lib/safe-fetch.test.ts`, Task 3).
2. **Alternate IP spellings (`2130706433`, `0x7f000001`, `[::ffff:127.0.0.1]`) and IPv6 metadata/private literals** — normalize then reject before any DNS lookup (`tests/lib/origin.test.ts`, `tests/lib/ip.test.ts`, Task 2).
3. **Hostile verification responses: oversized or chunked body, slow connection, HTML or extra lines, redirect** — bounded time/bytes, exact trimmed match only, failure message never echoes the body (`tests/lib/safe-fetch.test.ts`, Task 3; `tests/server/verification-service.test.ts`, Task 6).
4. **Wrong session, copied public token, double-click/in-flight check, or challenge expiring during a check** — wrong session returns 404, concurrent check returns 409, expiry returns 410, and a verified check is idempotent without another fetch (`tests/server/verification-service.test.ts`, Task 6; `tests/server/verification-handler.test.ts`, Task 7).
5. **Rate-limit boundaries and failed attempts** — 10th new challenge allowed, 11th returns 429 with `Retry-After`; failed checks count; returning an existing pending challenge does not consume the create budget (`tests/server/rate-limit.test.ts`, Task 4; `tests/server/verification-service.test.ts`, Task 6).

---

## File Map

```
.nvmrc, .env.example, .gitignore
next.config.ts                      # no-referrer + nosniff response headers
vitest.config.ts, tests/setup.ts    # Vitest + Testing Library
src/app/layout.tsx                  # noindex/nofollow metadata
src/app/page.tsx                    # home form
src/app/verify/[id]/page.tsx        # verify page (server component)
src/app/not-found.tsx               # expired / not found page
src/app/api/health/route.ts
src/app/api/verifications/route.ts
src/app/api/verifications/[id]/check/route.ts
src/components/home-form.tsx        # URL form -> POST /api/verifications
src/components/verify-panel.tsx     # file content, copy, verify, start over
src/lib/security/origin.ts          # normalizeOrigin, validateFetchUrl, error messages
src/lib/security/ip.ts              # isPublicAddress
src/lib/security/crypto.ts          # sha256Hex, hmacSha256, randomToken, constantTimeEqual
src/lib/security/semaphore.ts       # timed-count semaphore
src/lib/security/safe-fetch.ts      # SafeFetcher, SafeFetchError, createSafeFetcher
src/lib/verification/token.ts       # deriveVerificationToken, renderVerificationFile, verifyFileMatches
src/lib/verification/messages.ts    # failure reasons + plain-language messages
src/lib/verification/api-types.ts   # request/response DTOs shared by API and UI
src/server/config.ts                # loadConfig(env)
src/server/session.ts               # cookie parse/build, secret hash
src/server/request-ip.ts            # getClientIp, hashIp
src/server/rate-limit/limiter.ts    # RateLimitStore, consumeRateLimit, policies
src/server/verification/types.ts    # VerificationRecord, VerificationRepository
src/server/verification/service.ts  # createVerificationService
src/server/verification/handler.ts  # handleCreateVerification, handleCheckVerification
src/server/container.ts             # lazy production wiring (env/db/safeFetcher)
src/db/schema.ts                    # verifications, rate_limit_buckets
src/db/client.ts                    # createDatabase(url)
src/db/migrate.ts                   # apply Drizzle migrations (CLI script)
src/db/verification-repository.ts   # Drizzle VerificationRepository
src/db/rate-limit-store.ts          # Drizzle RateLimitStore
drizzle.config.ts, drizzle/         # generated SQL migrations (committed)
docs/railway-neon-setup.md          # deployment + smoke checklist
tests/                              # unit, handler, optional DB integration tests
```

---

### Task 1: Scaffold, test harness, config, health endpoint

**Files:**
- Create: scaffold files, `.nvmrc`, `.env.example`, `vitest.config.ts`, `tests/setup.ts`, `src/server/config.ts`, `src/app/api/health/route.ts`
- Modify: `package.json`, `.gitignore`, `README.md`
- Test: `tests/server/config.test.ts`, `tests/app/health.test.ts`

**Interfaces:**
- Produces: `loadConfig(env?: Record<string, string | undefined>): AppConfig` with `AppConfig = { databaseUrl: string; appSecret: string }`; `ConfigError` with `variable` and a message that never includes the env value.

- [ ] **Step 1: Scaffold without overwriting existing docs**

Run (PowerShell from repo root; retire the scaffold folder after copying):

```powershell
npx create-next-app@latest _scaffold --ts --eslint --tailwind --app --src-dir --import-alias "@/*" --use-npm --yes
Get-ChildItem _scaffold -Force | Where-Object { $_.Name -notin @('node_modules','.git','README.md','AGENTS.md') } | Copy-Item -Destination . -Recurse -Force
Remove-Item _scaffold -Recurse -Force
npm install
npm install drizzle-orm @neondatabase/serverless zod ipaddr.js
npm install -D drizzle-kit tsx vitest @vitejs/plugin-react jsdom @testing-library/react @testing-library/jest-dom @testing-library/user-event @types/ipaddr.js
```

Set `"name": "solid-octo-umbrella"` and `"engines": { "node": ">=22" }` in `package.json`; add scripts `"typecheck": "next typegen && tsc --noEmit"`, `"test": "vitest run"`, `"test:watch": "vitest"`, `"db:generate": "drizzle-kit generate"`, `"db:migrate": "tsx src/db/migrate.ts"`. Create `.nvmrc` containing `22`. Fix `.gitignore`: ensure `.env*` is ignored with `!.env.example` after it, plus `.next`, `node_modules`, `coverage`, `test-results`, `playwright-report`, `_scaffold`. Create `.env.example`:

```dotenv
DATABASE_URL=postgresql://user:password@ep-example.region.aws.neon.tech/neondb?sslmode=require
APP_SECRET=replace-with-at-least-32-random-characters-long
```

- [ ] **Step 2: Add Vitest config and write failing tests**

Create `vitest.config.ts` (node env, `setupFiles: ['./tests/setup.ts']`, include `tests/**/*.test.{ts,tsx}`, alias `@` to `./src`, React plugin) and `tests/setup.ts` (`import '@testing-library/jest-dom/vitest';`).

```ts
// tests/server/config.test.ts
import { describe, expect, it } from 'vitest';
import { ConfigError, loadConfig } from '@/server/config';

const valid = { DATABASE_URL: 'postgresql://u:p@example.neon.tech/db', APP_SECRET: 's'.repeat(32) };

describe('loadConfig', () => {
  it('returns config when both values are valid', () => {
    expect(loadConfig(valid)).toEqual({ databaseUrl: valid.DATABASE_URL, appSecret: valid.APP_SECRET });
  });
  it.each([
    [{ ...valid, DATABASE_URL: undefined }, 'DATABASE_URL'],
    [{ ...valid, DATABASE_URL: 'mysql://u:p@host/db' }, 'DATABASE_URL'],
    [{ ...valid, APP_SECRET: undefined }, 'APP_SECRET'],
    [{ ...valid, APP_SECRET: 'too-short' }, 'APP_SECRET'],
  ])('throws ConfigError naming %s', (env, variable) => {
    const error = (() => { try { loadConfig(env as Record<string, string>); } catch (e) { return e; } })();
    expect(error).toBeInstanceOf(ConfigError);
    expect((error as ConfigError).variable).toBe(variable);
    expect((error as ConfigError).message).toContain(variable);
    expect((error as ConfigError).message).not.toContain(env.APP_SECRET ?? 'too-short');
  });
  it('does not read env at module import', async () => {
    await expect(import('@/server/config')).resolves.toBeDefined();
  });
});
```

```ts
// tests/app/health.test.ts
import { expect, it } from 'vitest';
import { GET } from '@/app/api/health/route';

it('GET /api/health returns ok without env or database', async () => {
  const res = await GET();
  expect(res.status).toBe(200);
  await expect(res.json()).resolves.toEqual({ status: 'ok' });
});
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `npm test -- tests/server/config.test.ts tests/app/health.test.ts`
Expected: FAIL because `@/server/config` and `@/app/api/health/route` do not exist.

- [ ] **Step 4: Implement config and health**

`src/server/config.ts`: validate presence, `new URL(databaseUrl).protocol` in `postgres:`/`postgresql:`, and `appSecret.length >= 32`; throw `ConfigError(variable, message)` naming only the variable. `src/app/api/health/route.ts`: `export const dynamic = 'force-dynamic'; export function GET(): Response { return Response.json({ status: 'ok' }); }`.

- [ ] **Step 5: Run tests, build without env, commit**

Run: `npm test -- tests/server/config.test.ts tests/app/health.test.ts` (PASS), then `npm run build` with no `.env` present (PASS), then `git add -A && git commit -m "chore: scaffold Next.js app with config and test harness"`.

---

### Task 2: Origin normalization and public-address guard

**Files:**
- Create: `src/lib/security/ip.ts`, `src/lib/security/origin.ts`, `src/lib/security/crypto.ts`
- Test: `tests/lib/ip.test.ts`, `tests/lib/origin.test.ts`, `tests/lib/crypto.test.ts`

**Interfaces:**
- Produces: `isPublicAddress(address: string): boolean`; `normalizeOrigin(input: string): { ok: true; value: NormalizedOrigin } | { ok: false; code: OriginErrorCode }` where `NormalizedOrigin = { origin: string; protocol: 'http:' | 'https:'; hostname: string; port: 80 | 443 }`; `validateFetchUrl(raw: string, allowedOrigin?: string): URL` (throws `OriginValidationError` with `code`); `ORIGIN_ERROR_MESSAGES`; `sha256Hex`, `hmacSha256`, `randomToken(bytes?)`, `constantTimeEqual`.

- [ ] **Step 1: Write failing tests**

```ts
// tests/lib/ip.test.ts — table-driven
// allowed: '93.184.216.34', '8.8.8.8', '2606:2800:220:1:248:1893:25c8:1946', '[2606:4700:4700::1111]'
// blocked: '127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1',
//   '0.0.0.0', '224.0.0.1', '255.255.255.255', '::1', 'fc00::1', 'fd00:ec2::254', 'fe80::1',
//   '::ffff:127.0.0.1', '::ffff:10.0.0.1', 'not-an-ip', ''
```

```ts
// tests/lib/origin.test.ts (key cases)
expect(normalizeOrigin('example.com/path?q=1#frag')).toEqual({ ok: true, value: { origin: 'https://example.com', protocol: 'https:', hostname: 'example.com', port: 443 } });
expect(normalizeOrigin('HTTPS://Example.COM:443/a')).toMatchObject({ ok: true, value: { origin: 'https://example.com' } });
expect(normalizeOrigin('http://example.com:80/a')).toMatchObject({ ok: true, value: { origin: 'http://example.com', port: 80 } });
expect(normalizeOrigin('www.example.com')).toMatchObject({ ok: true, value: { origin: 'https://www.example.com' } });
expect(normalizeOrigin('https://user:pass@example.com')).toMatchObject({ ok: false, code: 'credentials_not_allowed' });
expect(normalizeOrigin('https://example.com:8443')).toMatchObject({ ok: false, code: 'non_standard_port' });
expect(normalizeOrigin('ftp://example.com')).toMatchObject({ ok: false, code: 'unsupported_scheme' });
expect(normalizeOrigin('http://localhost')).toMatchObject({ ok: false, code: 'blocked_host' });
for (const raw of ['http://127.0.0.1', 'http://2130706433', 'http://0x7f000001', 'http://[::1]', 'http://[::ffff:127.0.0.1]', 'http://169.254.169.254/latest'])
  expect(normalizeOrigin(raw)).toMatchObject({ ok: false, code: 'blocked_host' });
expect(() => validateFetchUrl('https://example.com:80/')).toThrow(OriginValidationError);
expect(() => validateFetchUrl('https://evil.example/x', 'https://example.com')).toThrow(/cross-origin|origin/i);
expect(validateFetchUrl('https://example.com/.well-known/site-scan-verify.txt?a=1').href).toBe('https://example.com/.well-known/site-scan-verify.txt?a=1');
```

`tests/lib/crypto.test.ts`: `sha256Hex('abc')` equals the known SHA-256 hex; `hmacSha256('key','value','hex')` is deterministic and differs when key changes; `randomToken()` has 32 decoded bytes and only base64url characters; `constantTimeEqual('a','a')` true, `('a','ab')` false.

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test -- tests/lib/ip.test.ts tests/lib/origin.test.ts tests/lib/crypto.test.ts`
Expected: FAIL (modules not found).

- [ ] **Step 3: Implement**

- `ip.ts`: parse with `ipaddr.js` (strip `[...]`), unwrap IPv6 IPv4-mapped addresses via `toIPv4Address()`, return true only when `range() === 'unicast'`; parse failure returns false.
- `origin.ts`: reject empty input; prepend `https://` only when input has no `scheme://` prefix; parse with `new URL`; allow only `http:`/`https:`; reject credentials; reject any non-empty `url.port` (WHATWG already drops explicit default ports); reject hostname `localhost`, `*.localhost`, trailing dot, or a literal IP that fails `isPublicAddress`; reject invalid host. `normalizeOrigin` uses `url.origin` (path/query/hash stripped). `validateFetchUrl` keeps path/query, applies the same scheme/credentials/standard-port/localhost/literal-IP checks, and when `allowedOrigin` is supplied requires exact `url.origin === allowedOrigin` (`cross_origin`). `ORIGIN_ERROR_MESSAGES` maps each `OriginErrorCode` to plain English.
- `crypto.ts`: Node `node:crypto` `createHash`, `createHmac`, `randomBytes`, `timingSafeEqual`, `randomUUID`.

- [ ] **Step 4: Run tests and commit**

Run: `npm test -- tests/lib/ip.test.ts tests/lib/origin.test.ts tests/lib/crypto.test.ts` (PASS). Commit: `git add src/lib/security tests/lib && git commit -m "feat: add origin normalization and public address guard"`.

### Task 3: Safe fetcher (SSRF-safe HTTP client)

**Files:**
- Create: `src/lib/security/safe-fetch.ts`
- Test: `tests/lib/safe-fetch.test.ts`

**Interfaces:**
- Produces: `SafeFetchError` with `code: SafeFetchErrorCode` (`'invalid_url' | 'blocked_address' | 'dns_error' | 'timeout' | 'network_error' | 'tls_error' | 'too_many_redirects' | 'cross_origin_redirect' | 'response_too_large'`); `type SafeFetcher = (url: string, options: SafeFetchOptions) => Promise<SafeFetchResult>`; `createSafeFetcher(deps?: { resolver?: DnsResolver; transport?: SafeTransport }): SafeFetcher`; `SCANNER_USER_AGENT = 'SolidOctoUmbrellaBot/0.1 (authorized ownership verification)'`.
- `SafeFetchOptions = { maxBytes: number; method?: 'GET' | 'HEAD'; headers?: Record<string, string>; timeoutMs?: number; connectTimeoutMs?: number; redirect?: 'manual' | 'follow'; maxRedirects?: number }` (defaults: GET, 10 000 ms, 5 000 ms, `'manual'`, 5).
- `SafeFetchResult = { status: number; headers: IncomingHttpHeaders; body: Buffer; url: string; truncated: false }`.
- `type DnsResolver = (hostname: string) => Promise<string[]>`; production default uses `node:dns/promises` `lookup(hostname, { all: true, verbatim: true })`, mapping to addresses. `SafeTransport = (target: URL, options: https.RequestOptions, onResponse: (res: IncomingMessage) => void) => ClientRequest`; production default calls `https.request` for `https:` and `http.request` for `http:`.

- [ ] **Step 1: Write failing tests**

Use a fake transport that records `(target, options)` and responds with a `Readable` cast as `IncomingMessage` carrying `statusCode`, `headers`, and pushed chunks. Default fake resolver returns `['93.184.216.34']` for every hostname. Key tests:

```ts
// mocked transport + resolver; assert:
expect(options.rejectUnauthorized).toBe(true);
expect(options.servername).toBe('example.com');
expect(options.headers).toMatchObject({ Host: 'example.com', 'User-Agent': SCANNER_USER_AGENT });
await new Promise<void>((resolve, reject) => options.lookup!('example.com', { all: true }, (err, list) => {
  expect(err).toBeNull(); expect(list).toEqual([{ address: '93.184.216.34', family: 4 }]); resolve();
}));

// blocked targets — fake transport must not be called:
resolver = async () => ['93.184.216.34', '10.0.0.5']; // mixed answers
await expect(fetcher('https://example.com/', { maxBytes: 1024 })).rejects.toMatchObject({ code: 'blocked_address' });
// also: resolver returns ['127.0.0.1'], ['169.254.169.254'], ['::1'], [] (dns_error), or throws (dns_error)

// redirects:
// manual (default): returns { status: 302, headers: { location: '/next' } } without calling transport again
// follow: '/next' same origin -> second request to https://example.com/next; resolver called again
// follow: 'https://other.example/' -> rejects { code: 'cross_origin_redirect' }
// follow: Location to https://private.example/ (resolver returns 10.0.0.1) -> rejects { code: 'blocked_address' }
// follow with maxRedirects: 1 and two 302s -> rejects { code: 'too_many_redirects' }

// body cap: stream 600 + 600 bytes with maxBytes: 1024 -> rejects { code: 'response_too_large' }; exactly 1024 bytes resolves
// timeouts: fake transport emits no response with timeoutMs: 30 -> rejects { code: 'timeout' };
//   fake request emits 'socket' then 'connect' without 'secureConnect' with connectTimeoutMs: 30 -> timeout
// TLS: fake request emits error { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' } -> rejects { code: 'tls_error' }
// network: fake request emits error { code: 'ECONNRESET' } -> rejects { code: 'network_error' }
// invalid URL / credentials / non-standard port -> rejects { code: 'invalid_url' } without DNS or transport
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test -- tests/lib/safe-fetch.test.ts` — Expected: FAIL (module not found).

- [ ] **Step 3: Implement `createSafeFetcher`**

Per request/hop, in this order:
1. `url = validateFetchUrl(currentUrl)`. Reject hostname `localhost`/`*.localhost`. For IP literals use the address directly; otherwise `addresses = await resolver(hostname)`. Empty list or resolver throw → `dns_error`. If **any** address fails `isPublicAddress` → `blocked_address`. Choose the first validated address.
2. Build options: `{ method, headers: { Accept: '*/*', ...options.headers, Host: url.host, 'User-Agent': SCANNER_USER_AGENT }, rejectUnauthorized: true, agent: false, lookup }`. For `https:` and a hostname (not IP literal), set `servername: hostname`. The custom `lookup` callback returns only the validated address: `callback(null, address, family)` normally, and `callback(null, [{ address, family }])` when `lookupOptions.all` is true. Never pass the resolver to Node.
3. Call `transport(url, requestOptions, onResponse)` and wrap in a Promise. Total timer `timeoutMs` destroys the request and rejects `timeout`. On `req` `'socket'`, if the socket is connecting, start a `connectTimeoutMs` timer cleared on `'connect'` and `'secureConnect'`; firing destroys the request and rejects `timeout`.
4. On response: for `HEAD`, resolve with empty body after `'end'`. Otherwise accumulate chunks; if total exceeds `maxBytes`, destroy response/request and reject `response_too_large` (never truncate).
5. Classify transport errors with `classifyTransportError`: TLS/cert codes (`ERR_TLS_*`, `ERR_SSL_*`, `DEPTH_ZERO_SELF_SIGNED_CERT`, `SELF_SIGNED_CERT_IN_CHAIN`, `UNABLE_TO_VERIFY_LEAF_SIGNATURE`, `CERT_HAS_EXPIRED`, `CERT_NOT_YET_VALID`) → `tls_error`; `ENOTFOUND`/`EAI_AGAIN` → `dns_error`; `ETIMEDOUT` → `timeout`; anything else → `network_error`.
6. Redirects: only for 301/302/303/307/308. `manual` returns the 3xx response. `follow` resolves `Location` against the current URL, rejects if missing or if `next.origin !== initialOrigin` (`cross_origin_redirect`), rejects after `maxRedirects` (`too_many_redirects`), and loops to step 1 so URL, DNS, and address checks rerun for every hop. Return the final URL in `result.url`.

- [ ] **Step 4: Run tests and typecheck**

Run: `npm test -- tests/lib/safe-fetch.test.ts` (PASS) and `npm run typecheck` (PASS). Commit: `git add src/lib/security/safe-fetch.ts tests/lib/safe-fetch.test.ts && git commit -m "feat: add SSRF-safe fetcher with strict TLS and byte caps"`.

---

### Task 4: Verification token, session helpers, rate limiter, semaphore

**Files:**
- Create: `src/lib/verification/token.ts`, `src/lib/verification/messages.ts`, `src/lib/verification/api-types.ts`, `src/server/session.ts`, `src/server/request-ip.ts`, `src/server/rate-limit/limiter.ts`, `src/lib/security/semaphore.ts`
- Test: `tests/lib/token.test.ts`, `tests/server/session.test.ts`, `tests/server/rate-limit.test.ts`, `tests/lib/semaphore.test.ts`

**Interfaces:**
- Produces: `VERIFY_FILE_PATH`, `deriveVerificationToken(appSecret, challengeId)`, `renderVerificationFile(token)` (returns `site-scan-verify=<token>\n`), `verifyFileMatches(body: Buffer | string, token): boolean` (exact match after `.trim()`).
- `SESSION_COOKIE_NAME = 'vscan_session'`, `SESSION_TTL_SECONDS = 2_592_000`, `generateSessionSecret()`, `isPlausibleSessionSecret(value?: string): value is string`, `hashSessionSecret(secret)`, `parseCookieHeader(header, name)`, `buildSessionCookie(secret)`.
- `getClientIp(request: Request): string`, `hashIp(appSecret, ip): string`.
- `RateLimitStore`, `consumeRateLimit`, `POLICIES`, `RATE_RECORD_RETENTION_MS`.
- `class Semaphore { constructor(limit: number); acquire(timeoutMs: number): Promise<(() => void) | null> }` — release function is idempotent.

- [ ] **Step 1: Write failing tests**

```ts
// tests/lib/token.test.ts
const token = deriveVerificationToken('a'.repeat(32), 'challenge-1');
expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
expect(deriveVerificationToken('a'.repeat(32), 'challenge-1')).toBe(token);
expect(deriveVerificationToken('b'.repeat(32), 'challenge-1')).not.toBe(token);
expect(deriveVerificationToken('a'.repeat(32), 'challenge-2')).not.toBe(token);
expect(renderVerificationFile(token)).toBe(`site-scan-verify=${token}\n`);
expect(verifyFileMatches(`  site-scan-verify=${token}\r\n`, token)).toBe(true);
expect(verifyFileMatches(`site-scan-verify=${token}\nextra`, token)).toBe(false);
expect(verifyFileMatches('site-scan-verify=wrong', token)).toBe(false);
expect(verifyFileMatches('', token)).toBe(false);
```

```ts
// tests/server/session.test.ts
const secret = generateSessionSecret();
expect(isPlausibleSessionSecret(secret)).toBe(true);
expect(Buffer.from(secret, 'base64url')).toHaveLength(32);
expect(hashSessionSecret(secret)).toMatch(/^[0-9a-f]{64}$/);
expect(hashSessionSecret(secret)).not.toContain(secret);
expect(buildSessionCookie(secret)).toBe(`vscan_session=${secret}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`);
expect(parseCookieHeader(`a=1; vscan_session=${secret}; b=2`, 'vscan_session')).toBe(secret);
expect(isPlausibleSessionSecret('short')).toBe(false);
expect(isPlausibleSessionSecret(undefined)).toBe(false);
```

```ts
// tests/server/rate-limit.test.ts — in-memory RateLimitStore counting per (keyHash, action, windowStart)
const policy = { limit: 10, windowMs: 3_600_000 };
const t0 = new Date('2026-12-24T10:15:00.000Z');
// calls 1..10 allowed true; call 11 allowed false with retryAfterSeconds === 2700 (to 11:00 UTC)
// a new window at 11:00 UTC is allowed again
// hashIp('secret', '203.0.113.9') is deterministic, 64 hex chars, never equals the IP or contains it
// getClientIp(new Request('http://x', { headers: { 'x-forwarded-for': '203.0.113.9, 10.0.0.1' } })) === '203.0.113.9'
// getClientIp(new Request('http://x')) === 'unknown'
```

```ts
// tests/lib/semaphore.test.ts
const sem = new Semaphore(2); const r1 = await sem.acquire(100); const r2 = await sem.acquire(100);
expect(r1 && r2).toBeTruthy();
await expect(sem.acquire(20)).resolves.toBeNull();     // third waits, times out
r1!(); r1!();                                           // idempotent release
const r3 = await sem.acquire(100); expect(r3).toBeTypeOf('function'); r2!(); r3!();
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test -- tests/lib/token.test.ts tests/server/session.test.ts tests/server/rate-limit.test.ts tests/lib/semaphore.test.ts` — Expected: FAIL (modules not found).

- [ ] **Step 3: Implement**

- `token.ts` uses `hmacSha256(appSecret, 'verify:' + challengeId, 'base64url')` and `constantTimeEqual` for matching. `body` Buffer converts with `.toString('utf8')`.
- `messages.ts`: `VerificationFailureReason = 'http_error' | 'redirected' | 'file_too_large' | 'content_mismatch' | 'blocked_target' | 'tls_error' | 'timeout' | 'unreachable'` and `VERIFICATION_FAILURE_MESSAGES` with plain-English text (redirect: file “must be served directly with HTTP 200 and no redirect”; too large: “larger than 1 KB”; mismatch: “contents did not match this verification code”; never include fetched content).
- `api-types.ts`: `CreateVerificationRequest = { url: string; startOver?: boolean }`; `PendingVerificationDto = { id; status: 'pending'; origin; filePath; fileContent; expiresAt }`; `VerifiedVerificationDto = { id; status: 'verified'; origin; verifiedUntil }`; `VerificationDto` union; `CheckVerificationResponse = { verified: true; id; origin; verifiedUntil } | { verified: false; reason: VerificationFailureReason; message: string }`; `ApiErrorBody = { error: string; message: string; retryAfterSeconds?: number }`. All timestamps are ISO strings.
- `session.ts`: cookie parsing splits on `;`, trims, compares the first `=`. Plausible secret = 43 base64url chars decoding to 32 bytes. Hash = `sha256Hex(secret)`.
- `request-ip.ts`: `getClientIp` uses first comma-separated value of `x-forwarded-for`, else `x-real-ip`, else `'unknown'`; `hashIp = hmacSha256(appSecret, 'ip:' + ip, 'hex')`.
- `limiter.ts`: `windowStartMs = Math.floor(now.getTime() / policy.windowMs) * policy.windowMs`; `count = await store.increment({ keyHash, action, windowStart: new Date(windowStartMs), now })`; `allowed = count <= policy.limit`; `retryAfterSeconds = Math.max(1, Math.ceil((windowStartMs + policy.windowMs - now.getTime()) / 1000))`; `RATE_RECORD_RETENTION_MS = 86_400_000`; `POLICIES = { verificationCreatePerIpHour: { limit: 10, windowMs: 3_600_000 }, verificationCheckPerIpHour: { limit: 30, windowMs: 3_600_000 }, verificationCheckPerChallengeHour: { limit: 10, windowMs: 3_600_000 } }`.
- `semaphore.ts`: FIFO queue of `{ resolve, timer }` waiters; `acquire` resolves immediately with an idempotent release closure when active < limit, otherwise queues with a `setTimeout(timeoutMs)` that resolves `null`; release decrements and hands the slot directly to the next live waiter without a transient over-limit.

- [ ] **Step 4: Run tests and commit**

Run: `npm test -- tests/lib/token.test.ts tests/server/session.test.ts tests/server/rate-limit.test.ts tests/lib/semaphore.test.ts` (PASS). Commit: `git add src/lib src/server tests/lib tests/server && git commit -m "feat: add verification token, session, rate limit, and semaphore primitives"`.

### Task 5: Database schema, migration, and Neon repositories

**Files:**
- Create: `src/db/schema.ts`, `src/db/client.ts`, `src/db/migrate.ts`, `src/db/verification-repository.ts`, `src/db/rate-limit-store.ts`, `drizzle.config.ts`, generated `drizzle/` SQL
- Test: `tests/db/repositories.test.ts` (runs only when `TEST_DATABASE_URL` is set)

**Interfaces:**
- Produces: `createDatabase(connectionString: string): Database`; tables `verifications` (`id uuid pk`, `origin text`, `session_hash text`, `status text check in ('pending','verified')`, `created_at`, `expires_at`, `verified_at nullable`, `check_in_flight_until nullable`; indexes on `(session_hash, origin, status)` and `expires_at`) and `rate_limit_buckets` (`key_hash text`, `action text`, `window_start timestamptz`, `count integer`, composite PK on all three; index on `window_start`).
- `DrizzleVerificationRepository implements VerificationRepository` (constructor takes `Database`).
- `DrizzleRateLimitStore implements RateLimitStore`: `increment` = single `INSERT ... ON CONFLICT (key_hash, action, window_start) DO UPDATE SET count = rate_limit_buckets.count + 1 RETURNING count`; `deleteOlderThan(cutoff)` deletes buckets with `window_start < cutoff`.
- Domain types and repository interface live in `src/server/verification/types.ts` (created in Task 6); this task imports them. `VerificationRepository` methods: `deleteExpired(now)`, `deletePending(sessionHash, origin)`, `findActivePending(sessionHash, origin, now)`, `findActiveVerified(sessionHash, origin, now)`, `findById(id)`, `insert(record)`, `tryClaimCheck(id, now, leaseUntil)`, `releaseCheck(id, leaseUntil)`, `markVerified(id, verifiedAt, expiresAt)`.

- [ ] **Step 1: Define `VerificationRecord` and `VerificationRepository` in `src/server/verification/types.ts`**

`VerificationRecord = { id: string; origin: string; sessionHash: string; status: 'pending' | 'verified'; createdAt: Date; expiresAt: Date; verifiedAt: Date | null; checkInFlightUntil: Date | null }`. Create the interface with the nine methods above, all returning Promises.

- [ ] **Step 2: Write the DB integration test (optional run)**

`tests/db/repositories.test.ts`: `const describeDb = process.env.TEST_DATABASE_URL ? describe : describe.skip;`. Inside, build `db = createDatabase(process.env.TEST_DATABASE_URL!)`, `beforeEach` deletes `rateLimitBuckets` then `verifications`. Tests:
- insert → `findById` returns the same fields; `findActivePending` ignores rows with `expiresAt <= now`; `findActiveVerified` returns only verified rows.
- `tryClaimCheck` succeeds once; a second claim while lease is active returns `null`; claiming after lease expiry succeeds; `releaseCheck(id, leaseUntil)` makes it claimable again only when both id and current lease match (a stale lease does not clear a newer holder); releasing a missing row is a no-op.
- `markVerified` changes status and expiry only while pending and unexpired; returns `null` for expired/missing rows.
- `deletePending` removes only that session+origin pending row; `deleteExpired` removes expired rows.
- `DrizzleRateLimitStore.increment` twice for the same key returns 1 then 2; `deleteOlderThan` removes only older windows.

- [ ] **Step 3: Run DB test to verify it skips/fails**

Run: `npm test -- tests/db/repositories.test.ts` (skipped without env). With a Neon test branch: set `DATABASE_URL` to the branch URL, run `npm run db:migrate`, then `$env:TEST_DATABASE_URL=$env:DATABASE_URL; npm test -- tests/db/repositories.test.ts` — initially FAIL (tables/modules missing).

- [ ] **Step 4: Implement schema, client, migration, repositories**

- `schema.ts`: Drizzle `pgTable` definitions exactly as in Interfaces, with `check('verifications_status_check', sql\`${t.status} in ('pending','verified')\`)`.
- `client.ts`: `drizzle(neon(connectionString), { schema })`; no module-level env read.
- `drizzle.config.ts`: `defineConfig({ schema: './src/db/schema.ts', out: './drizzle', dialect: 'postgresql', dbCredentials: { url: process.env.DATABASE_URL ?? 'postgresql://placeholder/placeholder' } })`.
- `migrate.ts`: async `main()` reads `process.env.DATABASE_URL` (throw if missing), calls `migrate(drizzle(neon(url)), { migrationsFolder: './drizzle' })` from `drizzle-orm/neon-http/migrator`, logs `"migrations applied"`, exits non-zero on error.
- Generate migration: `npm run db:generate`; commit the generated `drizzle/` folder.
- Repositories: `findActivePending` / `findActiveVerified` filter status, session hash, origin, `expiresAt > now`, order newest first, limit 1. `tryClaimCheck` is one conditional `UPDATE ... SET check_in_flight_until = leaseUntil WHERE id = id AND status = 'pending' AND expires_at > now AND (check_in_flight_until IS NULL OR check_in_flight_until <= now) RETURNING *`; `releaseCheck(id, leaseUntil)` sets lease null only when `id = id AND check_in_flight_until = leaseUntil` (stale releases are no-ops and missing rows are handled gracefully); `markVerified` conditionally updates pending rows with `expiresAt > verifiedAt`, sets `status='verified'`, `verifiedAt`, `expiresAt`, clears lease, returns the row or `null`. All timestamps pass through as JS `Date` (`timestamp(..., { withTimezone: true, mode: 'date' })`).

- [ ] **Step 5: Run tests, typecheck, commit**

Run: `npm test -- tests/db/repositories.test.ts` and `npm run typecheck` (PASS). If a Neon branch is available, run the env-enabled DB test too and report it. Commit: `git add src/db src/server/verification/types.ts drizzle drizzle.config.ts tests/db && git commit -m "feat: add verification schema, migration, and Neon repositories"`.

---

### Task 6: Verification service (create, check, page lookup)

**Files:**
- Create: `src/server/verification/service.ts`
- Test: `tests/server/verification-service.test.ts` (use in-memory implementations of `VerificationRepository`, `RateLimitStore`, and fake `SafeFetcher`; no network or DB)

**Interfaces:**
- Constants: `PENDING_TTL_MS = 86_400_000`, `VERIFIED_TTL_MS = 2_592_000_000`, `CHECK_LEASE_MS = 30_000`, `VERIFY_TIMEOUT_MS = 10_000`, `VERIFY_CONNECT_TIMEOUT_MS = 5_000`, `VERIFY_MAX_BYTES = 1024`, `VERIFY_BUSY_WAIT_MS = 10_000`, `VERIFY_SEMAPHORE_LIMIT = 2`.
- `createVerificationService(deps: { repo; rateLimitStore; fetcher: SafeFetcher; semaphore: Semaphore; appSecret: string; now?: () => Date; newId?: () => string }): VerificationService`.
- `VerificationService`:
  - `create({ url, sessionHash, ipHash, startOver }): Promise<CreateVerificationResult>` where result is `{ status: 'pending'; record; fileContent: string; created: boolean } | { status: 'verified'; record } | { status: 'invalid_url'; code: OriginErrorCode } | { status: 'rate_limited'; retryAfterSeconds: number }`.
  - `check({ id, sessionHash, ipHash }): Promise<CheckVerificationResult>` where result is `{ status: 'verified'; record } | { status: 'failed'; reason: VerificationFailureReason } | { status: 'not_found' } | { status: 'expired' } | { status: 'in_progress' } | { status: 'rate_limited'; retryAfterSeconds: number } | { status: 'busy'; retryAfterSeconds: number }`.
  - `getForSession({ id, sessionSecret }): Promise<VerificationDto | null>`.

- [ ] **Step 1: Write failing tests**

```ts
// Core flow (in-memory repo, fixed clock 2026-12-24T10:00:00Z, deterministic newId '00000000-0000-4000-8000-000000000001')
const created = await service.create({ url: 'https://example.com/a?b=1', sessionHash, ipHash, startOver: false });
expect(created).toMatchObject({ status: 'pending', created: true });
const token = deriveVerificationToken(SECRET, '00000000-0000-4000-8000-000000000001');
expect(created.fileContent).toBe(`site-scan-verify=${token}\n`);
// second create with same session/origin/startOver:false returns the same pending record (created:false), no new rate hit
// create again with startOver:true: deletes old pending, creates a new id/token (created:true)
// create for a session with an active verified row returns status 'verified' and inserts nothing

// Wrong session / public token copy / malformed challenge id:
await expect(service.check({ id: '00000000-0000-4000-8000-000000000001', sessionHash: hashSessionSecret('wrong'), ipHash })).resolves.toEqual({ status: 'not_found' });
expect(fetcher.calls).toHaveLength(0);
// A non-canonical UUID id (e.g. 'not-a-uuid', 'abc', uuid without hyphens) returns not_found before any repo/fetcher/rate call; getForSession returns null without repo access.

// Hostile / failing verification responses (each must return failed with the mapped reason, no content echoed):
// fetcher throws SafeFetchError('response_too_large') -> { status:'failed', reason:'file_too_large' }
// fetcher throws SafeFetchError('blocked_address') -> 'blocked_target'; 'tls_error' -> 'tls_error';
//   'timeout' -> 'timeout'; 'dns_error'|'network_error' -> 'unreachable'
// fetcher resolves status 302 -> 'redirected'; status 404 -> 'http_error'
// fetcher resolves status 200 body "site-scan-verify=wrong" -> 'content_mismatch'
// fetcher resolves status 200 body `  site-scan-verify=${token}\r\n` -> { status:'verified' }
// successful fetch options: URL `${origin}${VERIFY_FILE_PATH}`, maxBytes 1024, timeoutMs 10000, connectTimeoutMs 5000, redirect 'manual'
// verified record: status 'verified', verifiedAt = completedAt (now under fixed clock), expiresAt = completedAt + 30 days; second check is idempotent and fetcher.calls stays length 1
// mid-fetch expiry: if the challenge expires during the fetch, completion-time markVerified returns null -> expired, record stays pending, lease released
// failed attempts count: after a failed check, rate bucket count increased for both IP and challenge actions

// Expiry / in-flight / limits:
// expired pending record (expiresAt <= now) -> { status:'expired' }, no fetch, no lease taken
// in-flight: start check with a deferred fetcher; a second concurrent check -> { status:'in_progress' }; resolve the first -> verified
// lease covers worst-case hold: at t0 + 20_000 (past the old 15s lease, under the 30s lease) a second check is still in_progress with no second fetch/rate hit
// stale release: after the first lease expires at t0 + 30_001 and a second check claims a new lease, the first check's failure/finally releaseCheck(oldLease) leaves the second lease intact (third check is in_progress), then the second resolves verified
// global concurrency: Semaphore(2); start 3 checks on 3 pending challenges; only 2 fetches start until one resolves; third then starts
// challenge limit: 10 failed checks allowed, 11th -> { status:'rate_limited', retryAfterSeconds: 3600 } and fetcher.calls has 10 entries
// IP limit: with 3 challenges, 30 failed checks total across them allowed, 31st -> rate_limited (IP policy), no fetch
// create limit: 10 new challenges for one IP allowed, 11th -> rate_limited, nothing inserted
// busy: inject a Semaphore(2) whose 2 slots are held -> check resolves { status:'busy', retryAfterSeconds: 5 } and releases its lease
// getForSession: returns pending DTO with fileContent; verified DTO; null for wrong session, expired row, or malformed secret
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test -- tests/server/verification-service.test.ts` — Expected: FAIL (module not found).

- [ ] **Step 3: Implement**

`create`:
1. `normalizeOrigin(url)`; on failure return `{ status: 'invalid_url', code }`.
2. `now = deps.now()`. Run `repo.deleteExpired(now)` and `rateLimitStore.deleteOlderThan(new Date(now.getTime() - RATE_RECORD_RETENTION_MS))`.
3. If `!startOver`: return active verified record if any; then active pending record (with `fileContent = renderVerificationFile(deriveVerificationToken(appSecret, id))`, `created: false`). These lookups do not consume rate budget.
4. Consume `POLICIES.verificationCreatePerIpHour` with `keyHash: ipHash`, `action: 'verification_create'`; if denied return `rate_limited`.
5. If `startOver`, `repo.deletePending(sessionHash, origin)`. Insert `{ id: newId(), origin, sessionHash, status: 'pending', createdAt: now, expiresAt: new Date(now.getTime() + PENDING_TTL_MS), verifiedAt: null, checkInFlightUntil: null }`. Return pending with `created: true`.

`check`:
1. Validate `id` against canonical UUID regex `/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i`; malformed → `{ status: 'not_found' }` before any repo/rate/fetcher call. Then `now = deps.now()`; `record = repo.findById(id)`. Missing or `!constantTimeEqual(record.sessionHash, sessionHash)` → `not_found`.
2. Verified and `expiresAt > now` → `{ status: 'verified', record }` (no fetch, no rate hit). Verified or pending with `expiresAt <= now` → `expired`.
3. `const leaseUntil = new Date(now.getTime() + CHECK_LEASE_MS)`; `tryClaimCheck(id, now, leaseUntil)`; `null` → `in_progress`.
4. In `try/finally` (finally: release semaphore if acquired; `repo.releaseCheck(id, leaseUntil)` using the lease this request claimed):
   - Consume IP policy (`verification_check_ip`, key `ipHash`); if denied return `rate_limited`. Then challenge policy (`verification_check_per_challenge` action name `verification_check_challenge`, key = `hmacSha256(appSecret, 'challenge:' + id, 'hex')`); if denied return `rate_limited` (use that decision's `retryAfterSeconds`).
   - `release = await semaphore.acquire(VERIFY_BUSY_WAIT_MS)`; `null` → `{ status: 'busy', retryAfterSeconds: 5 }`.
   - `fetcher(record.origin + VERIFY_FILE_PATH, { maxBytes: VERIFY_MAX_BYTES, timeoutMs: VERIFY_TIMEOUT_MS, connectTimeoutMs: VERIFY_CONNECT_TIMEOUT_MS, redirect: 'manual', headers: { Accept: 'text/plain, */*;q=0.1' } })`.
   - 300–399 → `failed/redirected`; status ≠ 200 → `failed/http_error`; body fails `verifyFileMatches(body, deriveVerificationToken(appSecret, id))` → `failed/content_mismatch`.
   - After the file matches, capture completion time `completedAt = deps.now()` and call `repo.markVerified(id, completedAt, new Date(completedAt.getTime() + VERIFIED_TTL_MS))`; `null` → `expired` (so a challenge expiring during the fetch returns 410 at the handler); else `{ status: 'verified', record }`.
   - Catch `SafeFetchError` and map codes: `blocked_address→blocked_target`, `tls_error→tls_error`, `timeout→timeout`, `dns_error|network_error→unreachable`, `response_too_large→file_too_large`, anything else → `unreachable`. Rethrow non-`SafeFetchError`.

`getForSession`: reject if `!isPlausibleSessionSecret(sessionSecret)` or `id` is not a canonical UUID (return `null` before touching the repo); load `repo.findById(id)`; require matching `hashSessionSecret(sessionSecret)`; return pending DTO (derived `fileContent`) or verified DTO only when not expired; otherwise `null`.

- [ ] **Step 4: Run tests and commit**

Run: `npm test -- tests/server/verification-service.test.ts` (PASS). Commit: `git add src/server/verification/service.ts tests/server/verification-service.test.ts && git commit -m "feat: add ownership verification service with limits and safe fetch"`.

### Task 7: HTTP handlers, API routes, and lazy container

**Files:**
- Create: `src/server/verification/handler.ts`, `src/server/container.ts`, `src/app/api/verifications/route.ts`, `src/app/api/verifications/[id]/check/route.ts`
- Test: `tests/server/verification-handler.test.ts`

**Interfaces:**
- Produces: `VerificationHandlerDeps = { service: VerificationService; appSecret: string; newSessionSecret?: () => string }`; `handleCreateVerification(request: Request, deps): Promise<Response>`; `handleCheckVerification(request: Request, id: string, deps): Promise<Response>`.
- `src/server/container.ts` exports `getVerificationHandlerDeps(): VerificationHandlerDeps` and `getVerificationService(): VerificationService`. Both build config, database, repositories, `createSafeFetcher()`, `new Semaphore(VERIFY_SEMAPHORE_LIMIT)`, and the service lazily on first call and cache them. Importing the module must not read env or construct a database.

- [ ] **Step 1: Write failing handler tests**

Build an in-memory repo and rate store (reuse Task 6 test helpers), a fake fetcher, and `deps = { service, appSecret: SECRET }`. `req(body, cookie?, ip = '203.0.113.9')` builds a `Request` with `content-type: application/json`, `x-forwarded-for`, and optional `cookie: vscan_session=<cookie>`.

```ts
// Create
const res = await handleCreateVerification(req({ url: 'example.com/path?x=1' }), deps);
expect(res.status).toBe(201);
const body = await res.json();
expect(body).toMatchObject({ status: 'pending', origin: 'https://example.com', filePath: '/.well-known/site-scan-verify.txt' });
const cookie = res.headers.get('set-cookie')!;
expect(cookie).toMatch(/^vscan_session=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax$/);
expect(res.headers.get('cache-control')).toBe('no-store');
expect(body.fileContent).toBe(`site-scan-verify=${deriveVerificationToken(SECRET, body.id)}\n`);

// Same session again -> 200, same id, no new Set-Cookie
// startOver:true -> 201 with a different id and fileContent
// invalid JSON / missing url / extra property -> 400 { error: 'invalid_request' }, no Set-Cookie
// private URL 'http://127.0.0.1' -> 400 { error: 'invalid_url' }, no Set-Cookie
// 11 new challenges from one IP (varying session cookies) -> 11th is 429, Retry-After matches retryAfterSeconds, error 'rate_limited'

// Check
// no cookie -> 404 { error: 'not_found' }; fetcher not called
// another session's cookie -> 404 { error: 'not_found' }; fetcher not called
// fake 404 -> 200 { verified: false, reason: 'http_error', message: VERIFICATION_FAILURE_MESSAGES.http_error }
// fake 200 with matching file -> 200 { verified: true, id, origin, verifiedUntil: '2027-01-23T10:00:00.000Z' }
// repeat check -> 200 verified:true and fetcher still called once
// expired challenge -> 410 { error: 'expired' }
// in-flight challenge -> 409 { error: 'check_in_progress' }
// check rate limited -> 429 with Retry-After
// semaphore busy -> 503 with Retry-After: 5 and error 'busy'
// every response has Cache-Control: no-store
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test -- tests/server/verification-handler.test.ts` — Expected: FAIL (module not found).

- [ ] **Step 3: Implement handlers and routes**

- `handler.ts`: helper `json(body, status, extraHeaders?)` sets `content-type: application/json; charset=utf-8` and `cache-control: no-store`.
  - Create: parse JSON in try/catch; validate with `z.object({ url: z.string().min(1).max(2048), startOver: z.boolean().optional() }).strict()`; invalid → 400 `invalid_request` with a message that does not echo the payload. Read `vscan_session` via `parseCookieHeader(request.headers.get('cookie'), SESSION_COOKIE_NAME)`; if plausible use it and `newCookie = false`, else generate via `deps.newSessionSecret ?? generateSessionSecret` and `newCookie = true`. Pass `sessionHash = hashSessionSecret(secret)` and `ipHash = hashIp(deps.appSecret, getClientIp(request))`. Map results: `invalid_url` → 400 `{ error: 'invalid_url', message: ORIGIN_ERROR_MESSAGES[code] }`; `rate_limited` → 429 with `Retry-After` and `ApiErrorBody`; `verified` → 200 `VerifiedVerificationDto`; `pending` → 201 when `created` else 200 `PendingVerificationDto`. Add `Set-Cookie: buildSessionCookie(secret)` only for successful pending/verified results when `newCookie`. Never echo the URL or token in error messages.
  - Check: get cookie; if missing or implausible → 404 `{ error: 'not_found', message: 'Verification request not found.' }`. Call `service.check`. Map as in the tests; `failed` uses `VERIFICATION_FAILURE_MESSAGES[reason]` in a 200 `CheckVerificationResponse`. 429/503 include `Retry-After`; 409/410/404 use `{ error, message }`.
- Route files: add `export const runtime = 'nodejs'; export const dynamic = 'force-dynamic';`. `POST` in `route.ts` calls `handleCreateVerification(request, getVerificationHandlerDeps())`. `[id]/check/route.ts`: `POST(request: Request, context: { params: Promise<{ id: string }> })`, `const { id } = await context.params`, then `handleCheckVerification(request, id, getVerificationHandlerDeps())`.
- `container.ts`: module-level `let cached: ... | undefined`; inside `getContainer()` call `loadConfig()`, `createDatabase(config.databaseUrl)`, `new DrizzleVerificationRepository(db)`, `new DrizzleRateLimitStore(db)`, `createVerificationService({ repo, rateLimitStore, fetcher: createSafeFetcher(), semaphore: new Semaphore(VERIFY_SEMAPHORE_LIMIT), appSecret: config.appSecret })`, cache and return. No `console.log` of config.

- [ ] **Step 4: Run tests, typecheck, build, commit**

Run: `npm test -- tests/server/verification-handler.test.ts` (PASS), `npm run typecheck`, `npm run build` (PASS with no env). Commit: `git add src/server src/app/api/verifications tests/server/verification-handler.test.ts && git commit -m "feat: add verification API handlers, routes, and lazy container"`.

---

### Task 8: Home and verify UI, not-found page, privacy headers

**Files:**
- Create: `src/components/home-form.tsx`, `src/components/verify-panel.tsx`, `src/app/metadata.ts`, `src/app/page.tsx` (replace scaffold), `src/app/verify/[id]/page.tsx`, `src/app/not-found.tsx`
- Modify: `src/app/layout.tsx`, `next.config.ts`
- Test: `tests/ui/components.test.tsx`, `tests/app/privacy.test.ts`

**Interfaces:**
- Produces: `HomeForm` client component posting `CreateVerificationRequest` to `/api/verifications`, then `router.push('/verify/' + id)` for pending or `/verify/' + id` for verified. `VerifyPanel({ verification }: { verification: VerificationDto })` client component. Verify page: `export const dynamic = 'force-dynamic'`; reads `params: Promise<{ id: string }>` and `cookies()`, calls `getVerificationService().getForSession({ id, sessionSecret })`, and calls `notFound()` when `null`.

- [ ] **Step 1: Write failing tests**

```tsx
// tests/ui/components.test.tsx
// @vitest-environment jsdom
vi.mock('next/navigation', () => ({ useRouter: () => ({ push, refresh }) }));
// HomeForm: type 'example.com' into the labelled URL field, submit, expect fetch('/api/verifications', { method:'POST', ... body JSON.stringify({ url: 'example.com' }) })
//   and expect push('/verify/abc') using a mocked 201 response { status:'pending', id:'abc', ... }.
// VerifyPanel (pending DTO with id 'abc', origin 'https://example.com', fileContent 'site-scan-verify=TOKEN\n'):
//   shows the file path, fileContent, and "Copy" button;
//   clicking "Verify" calls fetch('/api/verifications/abc/check', { method: 'POST' });
//   on { verified:true, id:'abc', origin:'https://example.com', verifiedUntil:'2027-01-23T10:00:00.000Z' } calls refresh();
//   a second test returns { verified:false, reason:'content_mismatch', message:'The file was found, but its contents did not match this verification code.' }
//   and expects that message visible and refresh not called;
//   clicking "Start over" posts { url:'https://example.com', startOver:true } to '/api/verifications', then push('/verify/new-id').
```

```ts
// tests/app/privacy.test.ts
import nextConfig from '../../next.config';
it('sends no-referrer and nosniff on every path', async () => {
  const rules = await nextConfig.headers!();
  expect(rules).toContainEqual(expect.objectContaining({ source: '/(.*)', headers: expect.arrayContaining([
    { key: 'Referrer-Policy', value: 'no-referrer' }, { key: 'X-Content-Type-Options', value: 'nosniff' },
  ]) }));
});
// tests/app/privacy.test.ts also imports { rootMetadata } from '@/app/metadata':
expect(rootMetadata.robots).toEqual({ index: false, follow: false });
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test -- tests/ui/components.test.tsx tests/app/privacy.test.ts` — Expected: FAIL (modules not found / headers missing).

- [ ] **Step 3: Implement UI**

- Design tone: plain, calm, mobile-friendly Tailwind utilities; no hacker imagery. One `<h1>` per page; labelled inputs; visible focus rings; status text in an `aria-live="polite"` region; buttons disabled while a request is pending.
- `metadata.ts`: `export const rootMetadata: Metadata = { title: 'Solid Octo Umbrella — verify your website', description: 'Prove you own a website before running a safe, authorized security check.', robots: { index: false, follow: false } }`. `layout.tsx`: `export const metadata = rootMetadata;` and keep scaffold font/globals setup. `next.config.ts`: `async headers()` returning `source: '/(.*)'` with `Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`.
- Home (`page.tsx`): `Solid Octo Umbrella` heading, one-sentence purpose, short authorized-use line (“Only enter a site you own or have written permission to test.”), `HomeForm`, and compact “What it checks” / “What it never does” lists (headers and HTTPS; owned verification; no exploitation, brute force, or data extraction).
- `HomeForm`: text input labelled “Website address”, placeholder `example.com`, submit button with pending state; on submit POST `{ url }`; on 201/200 pending/verified navigate to `/verify/<id>`; on error show `body.message` (fallback “Something went wrong. Check the address and try again.”); on network failure show “We couldn't reach the scanner. Please try again.”.
- `VerifyPanel` pending state: `origin`, `<code>/.well-known/site-scan-verify.txt</code>`, `<pre>` with `fileContent`, Copy button (`navigator.clipboard.writeText`; state “Copied”), framework hints (“Next.js/Vite: put the file in `public/.well-known/`”, “Static host: create `.well-known/` at the site root”), “It must return HTTP 200 and must not redirect.”, expiry date, **Verify** button, **Start over** button. Check errors: read `CheckVerificationResponse` or `ApiErrorBody`; show `message` and retry hint when 429/503; 409 shows “A check is already running. Wait a few seconds and try again.”; 404/410 show the server message or a reload prompt. Start over sends `{ url: verification.origin, startOver: true }`; on `status:'pending'` with a new id call `router.push('/verify/' + id)` and `router.refresh()`.
- Verified state: “Ownership verified” heading, origin, “Verified until <date>”, and a note that scanning starts in the next milestone. No scan button yet.
- Verify page: server component, `await params` and `await cookies()`; pass `cookieStore.get(SESSION_COOKIE_NAME)?.value` to `getForSession`; if `null` call `notFound()`. Wrap in a centered card layout with a link home.
- `not-found.tsx`: “This page is missing or has expired.” plus a link to start again. No error details.

- [ ] **Step 4: Run tests, lint, build, manual dev check, commit**

Run: `npm test -- tests/ui/components.test.tsx tests/app/privacy.test.ts` (PASS), `npm run lint`, `npm run typecheck`, `npm run build` with no env (PASS). Optional manual: `npm run dev`, confirm `/` renders and `/verify/00000000-0000-0000-0000-000000000000` shows the not-found page; remember API calls need a real Neon DB. Commit: `git add src/components src/app next.config.ts tests/ui tests/app && git commit -m "feat: add home and verification UI with privacy headers"`.

### Task 9: Setup docs, full verification, and deployment smoke test

**Files:**
- Create: `docs/railway-neon-setup.md`
- Modify: `README.md` (mark Plan 1 ready; link setup doc)

- [ ] **Step 1: Write `docs/railway-neon-setup.md`**

Include these sections with exact commands:
1. **Neon:** create a free project; copy the pooled or direct connection string into `.env.local` as `DATABASE_URL`. Optionally create a separate branch for tests and use its URL as `TEST_DATABASE_URL`.
2. **Secrets:** generate `APP_SECRET` with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`; put it in `.env.local`; never commit `.env.local`. Confirm `.env.example` has only placeholders.
3. **Migrate:** `npm run db:generate` (already committed output) and `npm run db:migrate` with `DATABASE_URL` set. Explain that migrations run manually, not at app startup.
4. **Local run:** `npm run dev`; home at `http://localhost:3000`. To exercise verification end to end, use a second site you control (for example a Netlify site you own): after creating a challenge, add `.well-known/site-scan-verify.txt` at that site's root with the shown line, deploy, and click Verify. Note that `Secure` cookies are always on; use a current desktop browser for localhost testing.
5. **Railway:** create a Railway Free project from the GitHub repo (one replica). Set variables `DATABASE_URL` and `APP_SECRET`; build command `npm run build`; start command `npm start`; health check path `/api/health`. Confirm the deployed URL loads over HTTPS. Do not add Vercel for the scanner.
6. **Pre-launch smoke checklist** (manual, against your own site only):
   - `/` loads, shows authorized-use copy, and has `<meta name="robots" content="noindex, nofollow">`.
   - `curl -I https://<app>/` shows `Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`; `/api/health` returns `{"status":"ok"}`.
   - Entering a private address such as `127.0.0.1` shows an inline error and creates no challenge.
   - Creating a challenge shows the exact file path and line; reloading the verify page shows the same line; a different browser cannot view or verify it.
   - Verify fails with a clear message when the file is missing, when it contains the wrong line, and when its URL redirects; it succeeds when the exact file returns HTTP 200 with no redirect.
   - After verification, the page shows “Ownership verified” and a date 30 days ahead; reloading still shows verified.
   - “Start over” gives a new line and invalidates the old pending challenge.
   - Browser devtools shows `vscan_session` as HttpOnly, Secure, SameSite=Lax, Path=/, 30-day expiry.
   - Railway logs show no tokens, cookies, raw IPs, or response bodies.
   - Typos/expired verify links show the calm not-found page.

- [ ] **Step 2: Run the complete local verification**

Run each and require success:

```powershell
npm test
npm run typecheck
npm run lint
Remove-Item Env:DATABASE_URL,Env:APP_SECRET -ErrorAction SilentlyContinue
npm run build
```

Expected: all tests pass (DB integration tests may be reported skipped when `TEST_DATABASE_URL` is unset); typecheck and lint clean; production build succeeds without env vars. If a Neon branch is available, also run the env-enabled `tests/db/repositories.test.ts` and report the result.

- [ ] **Step 3: Commit and hand off**

Run: `git add docs/railway-neon-setup.md README.md && git commit -m "docs: add Railway and Neon setup with verification smoke checklist"`. Report what was verified locally, what was skipped (live DB/Neon tests, deployed smoke test), and stop. Live deployment and the deployed smoke test are done by the user (or in the later deployment milestone); do not configure GitHub remotes or push.

---

## Out of Scope for This Plan

Scan engine, crawler, headers/file/library/login checks, form probing, scan queue/worker, reports, report tokens, rate limits for scans, retention cleanup beyond verification/rate buckets, and full Playwright E2E belong to later slices in the design. Do not build `/api/scans`, report pages, or a scan button in this plan. The verified screen is a placeholder for the next milestone.

## Self-Review

- **Spec coverage:** URL normalization and exact-origin rules (§5) → Task 2; verification challenge, deterministic token, cookie session, check rules and limits (§6) → Tasks 3, 4, 6, 7; safe fetcher and strict TLS (§7) → Task 3; `verifications` and `rate_limit_buckets` tables, retention of expired rows and 24 h rate records, IP hashing (§8) → Tasks 4, 5, 6; home/verify/expired-not-found UI, tone, `noindex`, `no-referrer` (§9) → Task 8; unit, handler, optional DB integration tests, setup and smoke checklist (§10–11) → Tasks 1–9. Scan-side sections (§7 checks A–F, §8 worker/reports) are deferred by design; the plan’s Out of Scope section says so.
- **Step scan:** each task has a failing-test step, an implementation step with exact names/values, a passing verification step, and a commit. No task relies on “handle edge cases” or an undefined type. Commands are PowerShell-compatible for this Windows workspace, with bash-compatible git commands.
- **Type consistency:** `VerificationRecord` and repository methods in Tasks 5–7 match Task 6’s service; `RateLimitStore.increment/deleteOlderThan` match Tasks 4–5; `SafeFetcher`/`SafeFetchError` codes from Task 3 are the only codes mapped in Task 6; DTO field names (`verifiedUntil`, `fileContent`, `origin`, `filePath`) match across `api-types.ts`, handlers, service, and UI tests. `verifiedUntil` expected in Task 7 equals the fixed clock `2026-12-24T10:00:00Z` plus 30 days.
- **Review Focus tests present:** (1) mixed DNS and private redirect → Task 3; (2) alternate IP spellings and IPv6 literals → Task 2 (`origin`/`ip`); (3) oversized/slow/wrong-body/redirect responses → Tasks 3 and 6; (4) wrong session, double-click, expiry, idempotent verify → Tasks 6 and 7; (5) rate-limit boundaries and failed attempts counting → Tasks 4 and 6.
- **Proportion:** implementation bodies are described by signatures, exact constants, mapping tables, and verified behaviors; tests carry the exact assertions while implementation code is left to the builder. No unresolved placeholders remain.

