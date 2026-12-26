# Railway + Neon setup

This guide sets up **Solid Octo Umbrella** on free infrastructure: a single Next.js web service on Railway Free and a free Neon Postgres database. There is no Redis, cron job, or paid add-on.

You need Node.js 22 or newer (the repo has `.nvmrc` set to `22` and `package.json` requires `>=22`).

## 1. Create a Neon Postgres database

1. Sign in to [Neon](https://neon.tech) and create a free project.
2. Copy the project's connection string (pooled or direct). It starts with `postgresql://`.
3. In the repo root, create a file named `.env.local` and add the connection string:

   ```sh
   DATABASE_URL=postgresql://user:password@ep-example.region.aws.neon.tech/neondb?sslmode=require
   ```

   Use your real value, not the example placeholders.

4. Optional: create a separate branch in Neon for database tests and keep its connection string as `TEST_DATABASE_URL`. Database tests delete rows in the verification and rate-limit tables, so use a test branch or dedicated development database, never a database with data you care about.

`.env.local` is ignored by Git (`.gitignore` ignores `.env*` except `.env.example`). Never commit it.

## 2. Add `APP_SECRET`

Generate a random secret:

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"
```

Add it to `.env.local` as `APP_SECRET=...`. It must be at least 32 characters long. Keep it private and use the same value when you deploy.

Confirm `.env.example` contains only placeholders:

```sh
DATABASE_URL=postgresql://user:password@ep-example.region.aws.neon.tech/neondb?sslmode=require
APP_SECRET=replace-with-at-least-32-random-characters-long
```

## 3. Run database migrations

The initial migration is already committed in `drizzle/`. Migrations run manually, not when the app starts.

`npm run db:migrate` runs a standalone Node script, so it does not load `.env.local` automatically the way Next.js does. In the same PowerShell terminal, set `DATABASE_URL` first and run the migration:

```powershell
$env:DATABASE_URL = "postgresql://user:password@ep-example.region.aws.neon.tech/neondb?sslmode=require"
npm run db:migrate
```

Alternatively, load `.env.local` for that one command:

```powershell
npx tsx --env-file=.env.local src/db/migrate.ts
```

Expected output: `migrations applied`.

If you later change the schema, generate a new migration with `npm run db:generate` and commit the generated files in `drizzle/`. When the schema has not changed, `npm run db:generate` reports that there are no schema changes.

To run the optional database integration tests against your Neon test branch (PowerShell):

```powershell
$env:TEST_DATABASE_URL = "postgresql://user:password@ep-your-test-branch.region.aws.neon.tech/neondb?sslmode=require"
npm test -- tests/db/repositories.test.ts
```

Without `TEST_DATABASE_URL`, these 12 tests are reported as skipped and the rest of the suite still runs.

## 4. Run locally

Install dependencies and start the dev server:

```sh
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

To exercise verification end to end, use a second website you control (for example, a Netlify site you own):

1. Enter that site's address in the form and create a verification challenge.
2. Add `.well-known/site-scan-verify.txt` at the site's root containing the exact line shown in the app (`site-scan-verify=<token>`).
3. Deploy that site and click **Verify** in the app. The file must return HTTP 200 directly, with no redirect.

The session cookie always has the `Secure` attribute, including on localhost. Use a current desktop browser for local testing.

## 5. Deploy to Railway

1. Create a Railway Free project from your GitHub repository, with one replica.
2. Set these service variables:
   - `DATABASE_URL` — your Neon connection string.
   - `APP_SECRET` — the same 32+ character secret you generated.
3. Set the build command to `npm run build` and the start command to `npm start`.
4. Set the health check path to `/api/health`.
5. Deploy and confirm the deployed URL loads over HTTPS.

Do not add Vercel for the scanner; Railway is the intended host.

## 6. Pre-launch smoke checklist

Run these checks manually, and only against websites you own.

- [ ] `/` loads, shows the authorized-use copy, and has `<meta name="robots" content="noindex, nofollow">`.
- [ ] `curl -I https://<your-app>/` shows `Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`. On Windows PowerShell, use `curl.exe -I https://<your-app>/` or check the response headers in browser devtools.
- [ ] `/api/health` returns `{"status":"ok"}`.
- [ ] Entering a private address such as `127.0.0.1` shows an inline error and creates no challenge.
- [ ] Creating a challenge shows the exact file path and line. Reloading the verify page shows the same line. A different browser cannot view or verify it.
- [ ] Verify fails with a clear message when the file is missing, when it contains the wrong line, and when its URL redirects. It succeeds when the exact file returns HTTP 200 with no redirect.
- [ ] After verification, the page shows “Ownership verified” and a date 30 days ahead. Reloading still shows verified.
- [ ] “Start over” gives a new line and invalidates the old pending challenge.
- [ ] Browser devtools shows `vscan_session` as `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, with a 30-day expiry.
- [ ] Railway logs show no tokens, cookies, raw IPs, or response bodies.
- [ ] Typos or expired verify links show the calm not-found page.
