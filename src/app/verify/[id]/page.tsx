import type { Metadata } from 'next';
import { cookies } from 'next/headers';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { VerifyPanel } from '@/components/verify-panel';
import { getVerificationService } from '@/server/container';
import { SESSION_COOKIE_NAME } from '@/server/session';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Website verification — Solid Octo Umbrella',
};

export default async function VerifyPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const cookieStore = await cookies();
  const sessionSecret = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  const verification = await getVerificationService().getForSession({
    id,
    sessionSecret,
  });

  if (!verification) {
    notFound();
  }

  return (
    <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col px-5 py-10 sm:px-8 sm:py-14">
      <div className="mb-6">
        <Link
          href="/"
          className="inline-flex items-center gap-2 rounded-md text-sm font-medium text-ink-muted transition-colors hover:text-ink"
        >
          <span aria-hidden="true">←</span>
          Back to home
        </Link>
        <h1 className="mt-5 text-3xl font-semibold tracking-tight text-ink sm:text-4xl">
          Website verification
        </h1>
      </div>
      <VerifyPanel verification={verification} />
    </main>
  );
}
