import { CoverageMotif } from '@/components/coverage-motif';
import { HomeForm } from '@/components/home-form';

const CHECKS = [
  'Security headers and HTTPS.',
  'That you own the site before anything runs.',
];

const NEVER_DOES = [
  'Exploitation or attack attempts.',
  'Brute force or password guessing.',
  'Data extraction.',
];

export default function HomePage() {
  return (
    <main className="mx-auto flex w-full max-w-5xl flex-1 flex-col px-5 sm:px-8">
      <section className="grid items-center gap-10 pb-14 pt-12 sm:pt-16 lg:grid-cols-[minmax(0,1fr)_20rem] lg:gap-14 lg:pb-20 lg:pt-20">
        <div>
          <h1 className="text-4xl font-semibold leading-[1.05] tracking-tight text-ink sm:text-5xl">
            Solid Octo Umbrella
          </h1>
          <p className="mt-5 max-w-[36ch] text-lg leading-relaxed text-ink sm:text-xl">
            Prove you own a website before running a safe, authorized security check.
          </p>
          <div className="mt-8 max-w-xl">
            <HomeForm />
          </div>
          <p className="mt-5 max-w-xl text-sm leading-relaxed text-ink-muted">
            Only enter a site you own or have written permission to test.
          </p>
        </div>
        <div className="flex justify-center lg:justify-end">
          <CoverageMotif className="h-auto w-56 max-w-[20rem] sm:w-64 lg:w-full" />
        </div>
      </section>

      <section
        aria-label="What Solid Octo Umbrella checks and what it never does"
        className="grid gap-8 border-t border-line py-10 sm:grid-cols-2 sm:gap-12 sm:py-12"
      >
        <div>
          <h2 className="text-base font-semibold tracking-tight text-ink sm:text-lg">
            What it checks
          </h2>
          <ul className="mt-4 space-y-2.5 text-base leading-relaxed text-ink-muted">
            {CHECKS.map((item) => (
              <li key={item} className="flex gap-3">
                <span
                  aria-hidden="true"
                  className="mt-2.5 h-1.5 w-1.5 shrink-0 rounded-full bg-accent"
                />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h2 className="text-base font-semibold tracking-tight text-ink sm:text-lg">
            What it never does
          </h2>
          <ul className="mt-4 space-y-2.5 text-base leading-relaxed text-ink-muted">
            {NEVER_DOES.map((item) => (
              <li key={item} className="flex gap-3">
                <span
                  aria-hidden="true"
                  className="mt-2.5 h-1.5 w-1.5 shrink-0 rounded-full bg-line-strong"
                />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
      </section>
    </main>
  );
}
