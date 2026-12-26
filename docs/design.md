# Solid Octo Umbrella — Design

## 1. Intent and why

A free, public cybersecurity project for indie developers and small teams who can build websites quickly but are not security experts. They enter their own website, prove they control it, and receive a plain-language, prioritized report of what is exposed and how to fix it.

**Success:** a user can verify their site and receive a useful report within a few minutes, no unauthorized scan can be started, and the app runs at $0/month.

## 2. Goals and non-goals

**Goals**

- Public web app, website-address-only input, no accounts in v1 (data model allows adding them later).
- Ownership of the exact origin is proven before any scan. Reports live at private unguessable links and expire after 30 days.
- Safe outside checks plus gentle form probes, with evidence, confidence, and plain-language fixes.
- Free deployment: one long-running Next.js service on Railway Free + Neon free Postgres.
- Scan engine is a separate module from the UI/database so it can move to a dedicated worker later.
- An intentionally vulnerable local test site and automated tests, including safety tests.

**Non-goals / anti-goals**

- No code scanning, authenticated scanning, port scanning, brute force, credential attacks, WAF bypass, exploitation, data extraction, denial of service, stored XSS, blind/time-based SQLi, uploads, or touching payment/logout/delete flows.
- Not a penetration test or a security guarantee. No public directory of reports.
- No Vercel hosting for the scanner (its Fair Use Guidelines list “penetration testing” as never fair use). Railway’s rules forbid scanning sites you don’t own or aren’t authorized to test — verification enforces this.
- No accounts, billing, teams, or email notifications in v1. English UI only.

## 3. Constraints

- **Stack:** Next.js App Router + TypeScript, one repo and one service, React + Tailwind, Drizzle ORM with Neon’s serverless HTTP driver (no persistent database connection while idle).
- **Zero budget, no card:** Railway Free gives $5 usage/month, 0.5 GB RAM, 1 vCPU, one replica, and sleeps after 5–10 minutes without outbound traffic. Neon free gives 1 GB storage. No Redis, no cron, no paid add-ons.
- **Sleep-friendly:** no idle polling or background work. The UI polls only while a scan is active. Queued jobs survive a restart; a running scan interrupted by a restart is marked interrupted.
- **Maintainer:** comfortable with HTML/CSS/JS, React, Next.js, Git, Vercel/Netlify; beginner in security; about 8 hours/week.
- Cloudflare Workers Free was rejected (10 ms CPU and 50 subrequests per request are too tight).

## 4. Approaches considered

- **Chosen — Railway monolith + Neon:** one Next.js app; API creates a scan job and wakes an in-process worker; UI polls. Cold start can be slow or return one 502; a deploy mid-scan interrupts that scan.
- **Split frontend + scanner API:** better cold-start experience, but two deploys, CORS, and extra setup for little gain.
- **Oracle Always Free VPS:** always on, but needs a card and ongoing Linux, Docker, TLS, backup, and security maintenance.
- **Serverless (Vercel / Cloudflare Workers Free):** ruled out by policy and platform limits.

## 5. User flow and origin rules

1. **Home:** URL input, short authorized-use notice, what the scanner does and never does.
2. **Normalize to an exact origin:** `http` or `https`, standard ports only (80/443), path/query/fragment stripped, default to `https://` when no scheme is given. `www.example.com` and `example.com` are separate origins. Private/internal hosts are rejected before any request.
3. **Verify:** the server creates a challenge, sets a browser session cookie, and shows the file to publish: `/.well-known/site-scan-verify.txt`, containing `site-scan-verify=<token>`, plus copy-paste hints (e.g. `public/.well-known/` in Next.js). The user deploys it and clicks **Verify**. Only that file is fetched. Pending challenges last 24 hours.
4. **Verified:** the browser session is bound to that origin for 30 days. The user ticks “I own this site or have permission to test it” and starts the scan.
5. **Scan:** runs in the background; the UI shows phases and polls about every 2 seconds. Global budget: 90 seconds.
6. **Report:** private link, expired after 30 days, with copy, print, and delete options. Anyone with the link can view/delete; only the verified browser session can start scans.

**Origin behavior**

- For a verified `https://host`, the transport check also requests `http://host` on the same host to check HTTP→HTTPS redirects and HSTS. All crawling and probing stay on the verified origin.
- For a verified `http://host`, scanning stays there and reports missing HTTPS.
- Redirects to another host or scheme are noted as out of scope and not followed (except the same-host upgrade check).

## 6. Ownership verification and session design

- All secret tokens are 32 random bytes (base64url). The database stores only SHA-256 hashes of secrets.
- Cookie `vscan_session`: HttpOnly, Secure, SameSite=Lax, Path=/, 30-day lifetime. It holds a random session secret; the database stores its hash.
- **Challenge token:** the public file token is derived as `HMAC-SHA256(APP_SECRET, "verify:" + challengeId)` (base64url), so it is not stored raw and can be shown again on reload or in another tab. Requesting a challenge again returns the same active pending challenge; “Start over” deletes it and creates a new one. Verification records store the origin, challenge ID, session hash, status, and expiry.
- **`POST /api/verifications`:** validate URL, apply rate limit, create or return the active challenge, set the session cookie if absent.
- **`POST /api/verifications/:id/check`:** requires a matching session; fetches only the fixed path with strict TLS, requires HTTP 200, no redirect, body ≤ 1 KB, and an exact trimmed match. Limits: 10 checks/hour per challenge, 30/hour per IP, one in flight per challenge, two verification fetches globally at once; failed attempts count.
- **`POST /api/scans`** (later milestone): needs a verified, non-expired record for the exact origin and session cookie hash; otherwise 403.
- **Report token:** 32 random bytes, stored hashed, never in a URL path or query. Share link is `/scan#<token>`; the browser sends it in an `Authorization` header to `/api/reports`. App logs never include it, and platform access logs only see `/scan` and `/api/reports`.

## 7. Scan engine

A pure TypeScript module independent of Next.js and the database. Input: `{ scanId, origin, budgetMs }`; callbacks report findings and progress; fetcher, resolver, clock, and randomness are injectable for tests.

**Limits:** global 90 s budget; per-request timeout 10 s; connect timeout 5 s; at most 2 concurrent requests and ~250 ms between request starts; max 10 pages (depth 2), 2 MB per page, 10 MB total, ~150 HTTP requests; on 429/503 or `Retry-After`, back off or stop that check — never report a block as a vulnerability.

**Safe fetcher (SSRF protection)**

- Only `http`/`https`, standard ports; reject URLs with embedded credentials.
- Block localhost, private, loopback, link-local, multicast, unspecified, CGNAT, and cloud-metadata addresses. Resolve DNS, reject if any address is non-public, connect to the validated IP while keeping the Host header and TLS SNI, and revalidate every redirect (max 5). No cross-origin content redirects.
- Strict TLS everywhere. Certificate problems are recorded by a separate handshake inspection that sends no page requests. If an HTTPS certificate is invalid, verification cannot use HTTPS; the owner may verify `http://` if the file is served directly there, otherwise the certificate must be fixed first. Self-signed HTTPS origins are not scannable in v1.
- Stream responses with byte caps and timeouts; ignore proxy environment variables; keep an in-memory cookie jar only for the verified origin and only during the scan; never persist cookie values.
- Honest User-Agent identifying the scanner; no evasion.

**Checks**

- **A. Transport and headers:** HTTPS availability and same-host redirect, certificate validity/hostname/expiry (<14 days), TLS below 1.2, HSTS on HTTPS, mixed content on HTTPS pages. Security headers: CSP, X-Content-Type-Options, X-Frame-Options or CSP `frame-ancestors`, Referrer-Policy, Permissions-Policy. Server/X-Powered-By disclosure as Info. Cookie flags on `Set-Cookie` seen during crawl — names and flags only, never values.
- **B. Crawl:** start at the verified origin root; same-origin links only; skip logout/signout/delete/remove/cart/checkout/payment/upload/unsubscribe links and static file extensions; parse with cheerio.
- **C. Exposed files:** a fixed allowlist of at most 10 paths, e.g. `/.env`, `/.git/HEAD`, `/.git/config`, `/.svn/entries`, `/.DS_Store`, `/backup.zip`, `/backup.sql`, `/db.sql`, `/server-status`, `/phpinfo.php`. No wordlists. Every path needs a content validator. Never store file contents or env values; for `.env`, the report says only that the file is public and how many variable assignments it contains.
- **D. Outdated JS libraries:** scan script/asset URLs on crawled pages against a small offline rule set (jQuery, Bootstrap, AngularJS, Lodash, Moment.js; known vulnerable/EOL ranges). Only report explicitly detected versions.
- **E. Public admin/login pages:** discovered links plus at most four fixed paths (`/admin`, `/login`, `/wp-admin/`, `/phpmyadmin/`), confirmed by a 200 response and a password field. Reported as Info: not a vulnerability by itself; use MFA, rate limiting, and current software.
- **F. Light form probing:**
  - Max 5 forms from crawled pages; HTML forms only; same origin.
  - Eligible: GET search/filter forms, and POST login forms with exactly one identifier field, one password field, optional hidden fields, no CAPTCHA.
  - Skip forms with textarea, file input, multiple password fields, more than 6 visible inputs, cross-origin actions, CAPTCHA, or action/page words like logout, delete, remove, checkout, pay, order, unsubscribe, reset, upload, invite, contact, feedback.
  - Login probes use only a synthetic identifier `scanprobe+<random>@example.invalid` and a fixed dummy password. Never real or guessed credentials; the password field is never probed; never tries to succeed.
  - Per eligible text field, at most two probe submissions plus a baseline: (1) harmless marker `vscan<random>"'><vsp>` to detect unescaped reflection and, via HTML parsing, whether it becomes an element/attribute; (2) benign `vscan<random>'` compared with baseline for known database error signatures.
  - No boolean, UNION, stacked, time-based, or auth-bypass payloads. Hidden inputs/CSRF values are preserved. Delay ≥500 ms between submissions. Stop probing on 429/403/challenge/`Retry-After`. Cap probe submissions per scan (about 20).
  - Findings always say “Potential reflected XSS — needs manual confirmation” or “Potential SQL injection (database error signature) — needs manual confirmation.” Never “confirmed.”
- **Evidence and redaction:** never store full response bodies or HTML. Store only capped snippets and structured facts. Never store cookie values, auth headers, env values, or secret tokens in the database, report, or logs. All evidence is rendered as escaped text.

## 8. Queue, data, limits, retention

- **Tables:** `verifications`; `scans` (token hash, origin, status, phase, safe error code, timestamps, expiry); `findings` (scan, check, severity, confidence, title, summary, affected URL, evidence JSON, remediation); `rate_limit_buckets` (hashed key, action, window start, count).
- **Statuses:** `queued` → `running` → `completed`, `partial` (budget hit), `interrupted` (process died), or `failed`. Findings are written as they are found. A `partial`, `interrupted`, or `failed` scan with saved findings shows an “Incomplete scan” report plus the phase/checks that didn’t finish and a retry button (retry starts a new scan if the session is still verified).
- **Worker:** one scan at a time, in-process, claimed atomically in Postgres (`FOR UPDATE SKIP LOCKED`). Woken by scan creation, by status polling when work is queued, and on process start; no polling while idle. Running scans older than budget + 60 s are marked interrupted on the next wake.
- **API:** `POST /api/verifications`; `POST /api/verifications/:id/check`; `POST /api/scans`; `GET /api/reports` and `DELETE /api/reports` with `Authorization: Bearer <report-token>`; `GET /api/health`.
- **Rate limits:** challenges 10/hour/IP; verification checks as in section 6; scan creation 5/hour/IP and 15/day/IP; queue max 3 pending; global 1 running; global 50 scans/day. 429 responses include `Retry-After`. IPs are stored only as HMAC hashes with `APP_SECRET`.
- **Retention:** pending challenges 24 h; verified sessions 30 days; reports/findings 30 days; rate records 24 h. Expired rows are cleaned up opportunistically during requests/worker activity; no cron. Delete removes a report immediately. Verified verification rows past their expiry are treated as unavailable even if not yet deleted.

## 9. UI

- **Pages:** home, verify, scan progress, report, expired/not found.
- **Tone:** plain, calm, trustworthy, mobile-friendly; no scare tactics or hacker clichés.
- **Home:** what it checks, what it never does, authorized-use line.
- **Verify:** file path and contents, copy button, framework hints, Verify button, clear failure messages.
- **Progress:** phase list, elapsed time, cold-start “waking scanner” retry, partial/interrupted states.
- **Report:** summary counts; groups “Fix first”, “Worth fixing”, “Minor & info”, “Passed checks”. Each finding: title, affected URL, severity, confidence, what we found, why it matters, evidence, how to fix. Copy-link, delete, expiry date, disclaimer, print-friendly. Basic keyboard/focus/contrast accessibility.
- Root metadata sets `robots: { index: false, follow: false }`; pages set `Referrer-Policy: no-referrer`.

## 10. Testing and verification

- **Unit tests (Vitest):** URL normalization, IP/SSRF checks, redirects, verifier matching, header/cookie checks, file validators, library matching, form selection, marker/error detection, redaction, rate limits, token hashing.
- **Local vulnerable fixture** (dev/test only, never deployed): dummy `.env`, `.git/HEAD`, missing headers, old jQuery URL, reflected search form, fake SQL-error response, login form, plus trap endpoints (logout/delete/checkout/upload) that tests assert were never requested. Injectable fetcher/resolver lets tests use localhost without weakening the production guard.
- **Integration tests:** full API flow, worker lifecycle (queued, completed, budget partial, interrupted recovery), rate limits, report lookup/delete. Database integration tests run only when `TEST_DATABASE_URL` is supplied and use a Neon test branch.
- **Safety tests:** scan without verification or with the wrong session → 403/404; a copied public verification token cannot start scans; private/loopback/metadata targets and redirects blocked; trap endpoints untouched; no secrets in report JSON or logs.
- **Browser test (Playwright)** for the golden path when the full flow exists.
- **Manual smoke test** on the deployed app against an owned test site, then a pre-launch checklist: Secure cookies, limits active, cleanup works, `noindex`, `no-referrer`, security headers, debug off.

## 11. Deployment and operations

GitHub repo → Railway Free service running `next start` → Neon free Postgres via Drizzle migrations. Environment variables: `DATABASE_URL`, `APP_SECRET`, optional scan-limit settings. No cron, Redis, or paid add-ons. `/api/health` for diagnostics. Railway usage checked after launch; the 50 scans/day cap protects the $5 credit.

## 12. Size and build order

Project-sized: roughly **60–80 hours**, about **8–10 weeks at 8 hours/week**. Each slice is demoable and tested before the next.

| Slice | Outcome | Status |
| --- | --- | --- |
| 1. Foundation, safe fetching, verification | User can verify ownership of a site through the app | Implemented |
| 2. Scan engine: crawl + starter checks | Engine returns findings for a verified origin against the local fixture | Planned |
| 3. Form probing + safety fixture | Gentle form probes with all safety tests | Planned |
| 4. Queue, reports, limits, retention | Background scans, private report links, caps and cleanup | Planned |
| 5. Full UI, browser E2E, deployment | Complete public v1 deployed on Railway + Neon | Planned |

**Left to implementation:** exact library rules and severity weights within the stated categories, UI component choice, test database setup, and route/schema naming.
