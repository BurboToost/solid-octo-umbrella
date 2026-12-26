# Solid Octo Umbrella

A free, public, authorized website vulnerability scanner for indie developers and small teams who build websites but are not security experts. Enter a public website address, prove you control it, and get a plain-language, prioritized report of common weaknesses and how to fix them.

> **Status:** Early development. Ownership verification is implemented — including the safe fetcher, signed session cookie, verification API, and verification UI. The scan engine and report pages are not built yet.

## Why

Indie and small-team websites ship fast, often without a security review. Most scanning tools are built for security specialists: noisy, jargon-heavy, and easy to misuse against sites the user does not own. This project aims for the opposite:

- **Authorized by design** — no scan runs until the user proves control of the exact website address.
- **Safe by default** — outside checks plus very gentle form probes; no exploitation, brute force, data extraction, or denial of service.
- **Plain language** — every finding explains what was found, why it matters, and how to fix it, with honest confidence levels.
- **Free to run** — Railway Free service + Neon free Postgres; no paid add-ons, no cron, no Redis.

## Development

```sh
npm install
npm run dev
npm test
npm run typecheck
npm run lint
npm run build
```

See [Railway + Neon setup](docs/railway-neon-setup.md) for creating `.env.local`, running migrations, local verification, deployment, and the pre-launch checklist.

## Documentation

- [Design document](docs/design.md) — goals, safety rules, architecture, checks, data model, UI, testing, and deployment.
- [Railway + Neon setup](docs/railway-neon-setup.md) — database, secrets, migrations, local run, deployment, and smoke checklist.

## Tech stack

- Next.js (App Router) + TypeScript + React + Tailwind CSS
- Drizzle ORM + Neon serverless Postgres (HTTP driver)
- Vitest for unit/integration tests; Testing Library for UI tests
- One Railway Free web service; GitHub for source control and deploys

## Roadmap

| # | Milestone | Outcome | Status |
| --- | --- | --- | --- |
| 1 | Foundation, safe fetching, verification | User can verify ownership of a site through the app | Done |
| 2 | Scan engine: crawl + starter checks | Engine returns findings for a verified origin against a local test fixture | Next |
| 3 | Form probing + safety fixture | Gentle form probes with all safety tests | Planned |
| 4 | Queue, reports, limits, retention | Background scans, private report links, caps and cleanup | Planned |
| 5 | Full UI, browser E2E, deployment | Complete public v1 on Railway + Neon | Planned |

## Ground rules

- Only scan websites you own or have written permission to test.
- Never commit real secrets (`.env`, database URLs, `APP_SECRET`). Use `.env.example` as the template.
- No accounts in v1; report links are private and expire after 30 days.
- The scanner never exploits a finding, extracts data, bypasses authentication, or attacks third-party services.

## License

[MIT](LICENSE) © BurboToost
