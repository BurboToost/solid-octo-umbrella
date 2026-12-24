import Link from 'next/link';
import { UmbrellaMark } from '@/components/umbrella-mark';

export default function NotFound() {
  return (
    <main className="mx-auto flex w-full max-w-xl flex-1 flex-col items-center justify-center px-5 py-20 text-center sm:px-8">
      <span
        aria-hidden="true"
        className="flex h-14 w-14 items-center justify-center rounded-full bg-accent-soft text-accent"
      >
        <UmbrellaMark className="h-7 w-7" />
      </span>
      <h1 className="mt-6 text-3xl font-semibold tracking-tight text-ink sm:text-4xl">
        This page is missing or has expired.
      </h1>
      <p className="mt-3 max-w-sm text-base leading-relaxed text-ink-muted">
        The link may be mistyped, or it may have expired. Start again to create a
        fresh verification.
      </p>
      <Link
        href="/"
        className="mt-7 inline-flex h-11 items-center justify-center rounded-lg bg-accent px-6 text-sm font-semibold text-accent-contrast transition-colors hover:bg-accent-strong"
      >
        Start again
      </Link>
    </main>
  );
}
