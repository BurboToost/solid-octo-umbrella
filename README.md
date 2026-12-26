# Solid Octo Umbrella

An authorized, non-destructive website vulnerability scanner for developers who build websites but are not security experts. A user enters a public website address, proves they control it, and gets a plain-language, prioritized report of common weaknesses and how to fix them.

> **Status:** Plan 1 ready — the app can verify ownership of a website through a safe fetcher and signed session cookie. Scanning (Plan 2) is the next milestone.

## Why

Indie and “vibe-coded” websites ship fast, often without a security review. Most scanning tools are built for security specialists: noisy, jargon-heavy, and easy to misuse against sites the user does not own. This project aims for the opposite:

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

- [Design document](docs/superpowers/specs/2026-12-24-website-vulnerability-scanner-design.md) — approved design: goals, safety rules, architecture, checks, data model, UI, testing, and deployment.
- [Plan 1: Foundation, safe fetching, and verification](docs/superpowers/plans/2026-12-24-foundation-and-verification.md) — step-by-step first milestone.
- [Railway + Neon setup](docs/railway-neon-setup.md) — database, secrets, migrations, local run, deployment, and smoke checklist.

Plans for later milestones (scan engine, form probing, queue/reports, full UI and deployment) are written just before each milestone starts, once the previous one is working and tested.

## Planned stack

- Next.js (App Router) + TypeScript + React + Tailwind CSS
- Drizzle ORM + Neon serverless Postgres (HTTP driver)
- Vitest for unit/integration tests; Testing Library for UI tests
- One Railway Free web service; GitHub for source control and deploys

## Milestones

| # | Milestone | Outcome |
| --- | --- | --- |
| 1 | Foundation, safe fetching, verification | User can verify ownership of a site through the app (Plan 1 ready) |
| 2 | Scan engine: crawl + starter checks | Engine returns findings for a verified origin against a local test fixture |
| 3 | Form probing + safety fixture | Gentle form probes with all safety tests |
| 4 | Queue, reports, limits, retention | Background scans, private report links, caps and cleanup |
| 5 | Full UI, browser E2E, deployment | Complete public v1 on Railway + Neon |

## Ground rules

- Only scan websites you own or have written permission to test.
- Never commit real secrets (`.env`, database URLs, `APP_SECRET`). Use `.env.example` as the template.
- No accounts in v1; report links are private and expire after 30 days.
- The scanner never exploits a finding, extracts data, bypasses authentication, or attacks third-party services.
