'use client';

import { useEffect, useId, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { VerificationDto } from '@/lib/verification/api-types';

const CHECK_IN_PROGRESS_ERROR =
  'A check is already running. Wait a few seconds and try again.';
const CHECK_UNAVAILABLE_ERROR = 'Reload the page or start again from the beginning.';
const CHECK_FALLBACK_ERROR = 'The check could not be completed. Try again in a moment.';
const NETWORK_ERROR = "We couldn't reach the scanner. Check your connection and try again.";
const RATE_LIMITED_ERROR = 'Too many requests. Try again later.';
const BUSY_ERROR = 'Verification is busy right now. Try again in a moment.';
const START_OVER_FALLBACK_ERROR =
  "We couldn't start a new verification. Try again in a moment.";
const COPY_UNAVAILABLE_ERROR =
  "Clipboard access isn't available in this browser. Select the file contents and copy them manually.";

const DATE_FORMAT = new Intl.DateTimeFormat('en-US', {
  year: 'numeric',
  month: 'long',
  day: 'numeric',
  timeZone: 'UTC',
});

type Notice = { tone: 'error' | 'info'; text: string };
type PendingAction = 'verify' | 'startOver' | null;

function formatUtcDate(iso: string): string | null {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : DATE_FORMAT.format(date);
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : undefined;
}

function nonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function errorMessageFrom(body: unknown): string | undefined {
  return nonEmptyString(asRecord(body)?.message);
}

function retryAfterSecondsFrom(body: unknown): number | undefined {
  const value = asRecord(body)?.retryAfterSeconds;
  return typeof value === 'number' && Number.isFinite(value) && value > 0
    ? Math.ceil(value)
    : undefined;
}

function retryAfterHint(seconds: number | undefined): string {
  if (seconds === undefined) {
    return 'Retry in a moment.';
  }
  return `Retry in ${seconds} ${seconds === 1 ? 'second' : 'seconds'}.`;
}

function rateLimitedText(status: number, body: unknown): string {
  const fallback = status === 429 ? RATE_LIMITED_ERROR : BUSY_ERROR;
  const message = errorMessageFrom(body) ?? fallback;
  return `${message} ${retryAfterHint(retryAfterSecondsFrom(body))}`;
}

function checkErrorText(status: number, body: unknown): string {
  if (status === 409) {
    return CHECK_IN_PROGRESS_ERROR;
  }
  if (status === 429 || status === 503) {
    return rateLimitedText(status, body);
  }
  if (status === 404 || status === 410) {
    return errorMessageFrom(body) ?? CHECK_UNAVAILABLE_ERROR;
  }
  return errorMessageFrom(body) ?? CHECK_FALLBACK_ERROR;
}

function startOverErrorText(status: number, body: unknown): string {
  if (status === 429 || status === 503) {
    return rateLimitedText(status, body);
  }
  return errorMessageFrom(body) ?? START_OVER_FALLBACK_ERROR;
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return undefined;
  }
}

const PRIMARY_BUTTON_CLASS =
  'inline-flex h-11 w-full cursor-pointer items-center justify-center rounded-lg bg-accent px-5 text-sm font-semibold text-accent-contrast transition-colors hover:bg-accent-strong disabled:cursor-not-allowed disabled:opacity-70 sm:w-auto';
const SECONDARY_BUTTON_CLASS =
  'inline-flex h-11 w-full cursor-pointer items-center justify-center rounded-lg border border-line-strong bg-surface px-5 text-sm font-semibold text-ink transition-colors hover:bg-surface-muted disabled:cursor-not-allowed disabled:opacity-60 sm:w-auto';
const CARD_CLASS =
  'overflow-hidden rounded-2xl border border-line bg-surface shadow-[0_1px_2px_rgba(19,32,31,0.04),0_16px_40px_-24px_rgba(19,32,31,0.25)]';

function noticeClass(tone: Notice['tone']): string {
  return tone === 'error'
    ? 'rounded-lg border border-danger-line bg-danger-surface px-4 py-3 text-sm leading-relaxed text-danger-ink'
    : 'rounded-lg border border-line bg-surface-muted px-4 py-3 text-sm leading-relaxed text-ink';
}

export function VerifyPanel({ verification }: { verification: VerificationDto }) {
  const router = useRouter();
  const headingId = useId();
  const [notice, setNotice] = useState<Notice | null>(null);
  const [pendingAction, setPendingAction] = useState<PendingAction>(null);
  const [copied, setCopied] = useState(false);
  const copiedTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copiedTimer.current !== null) {
        clearTimeout(copiedTimer.current);
      }
    };
  }, []);

  if (verification.status === 'verified') {
    const verifiedUntil = formatUtcDate(verification.verifiedUntil);
    return (
      <section aria-labelledby={headingId} className={CARD_CLASS}>
        <div aria-hidden="true" className="h-1.5 bg-accent" />
        <div className="p-6 sm:p-8">
          <div className="flex items-start gap-4">
            <span
              aria-hidden="true"
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-full bg-accent-soft text-accent"
            >
              <svg
                viewBox="0 0 24 24"
                className="h-5 w-5"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M5 12.5l4.5 4.5L19 7.5" />
              </svg>
            </span>
            <div className="min-w-0">
              <h2
                id={headingId}
                className="text-2xl font-semibold tracking-tight text-ink sm:text-[1.75rem]"
              >
                Ownership verified
              </h2>
              <p className="mt-2 break-all font-mono text-sm text-ink-muted">
                {verification.origin}
              </p>
            </div>
          </div>
          <div className="mt-6 border-t border-line pt-5">
            <p className="text-base text-ink">
              Verified until {verifiedUntil ?? verification.verifiedUntil}
              {verifiedUntil ? <span className="text-ink-muted"> (UTC)</span> : null}.
            </p>
            <p className="mt-2 text-sm leading-relaxed text-ink-muted">
              Scanning starts in the next milestone. Nothing else runs on your site yet.
            </p>
          </div>
        </div>
      </section>
    );
  }

  const expiryDate = formatUtcDate(verification.expiresAt);
  const actionsDisabled = pendingAction !== null;

  async function handleCopy() {
    if (verification.status !== 'pending') {
      return;
    }
    const clipboard = navigator.clipboard;
    if (!clipboard || typeof clipboard.writeText !== 'function') {
      setNotice({ tone: 'info', text: COPY_UNAVAILABLE_ERROR });
      return;
    }
    try {
      await clipboard.writeText(verification.fileContent);
      setCopied(true);
      if (copiedTimer.current !== null) {
        clearTimeout(copiedTimer.current);
      }
      copiedTimer.current = setTimeout(() => setCopied(false), 2500);
    } catch {
      setNotice({ tone: 'info', text: COPY_UNAVAILABLE_ERROR });
    }
  }

  async function handleVerify() {
    if (verification.status !== 'pending' || pendingAction !== null) {
      return;
    }
    const id = verification.id;
    setNotice(null);
    setPendingAction('verify');
    try {
      const response = await fetch('/api/verifications/' + id + '/check', {
        method: 'POST',
      });
      const body = await readJson(response);
      if (response.ok) {
        const result = asRecord(body);
        if (result?.verified === true) {
          router.refresh();
        } else if (result?.verified === false) {
          setNotice({
            tone: 'error',
            text: nonEmptyString(result.message) ?? CHECK_FALLBACK_ERROR,
          });
        } else {
          setNotice({ tone: 'error', text: CHECK_FALLBACK_ERROR });
        }
      } else {
        setNotice({ tone: 'error', text: checkErrorText(response.status, body) });
      }
    } catch {
      setNotice({ tone: 'error', text: NETWORK_ERROR });
    } finally {
      setPendingAction(null);
    }
  }

  async function handleStartOver() {
    if (verification.status !== 'pending' || pendingAction !== null) {
      return;
    }
    const origin = verification.origin;
    setNotice(null);
    setPendingAction('startOver');
    try {
      const response = await fetch('/api/verifications', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: origin, startOver: true }),
      });
      const body = await readJson(response);
      if (response.ok) {
        const result = asRecord(body);
        const id = nonEmptyString(result?.id);
        if (result?.status === 'pending' && id) {
          router.push('/verify/' + id);
          router.refresh();
        } else {
          setNotice({ tone: 'error', text: START_OVER_FALLBACK_ERROR });
        }
      } else {
        setNotice({ tone: 'error', text: startOverErrorText(response.status, body) });
      }
    } catch {
      setNotice({ tone: 'error', text: NETWORK_ERROR });
    } finally {
      setPendingAction(null);
    }
  }

  return (
    <section aria-labelledby={headingId} className={CARD_CLASS}>
      <div aria-hidden="true" className="h-1.5 bg-accent" />
      <div className="p-6 sm:p-8">
        <h2
          id={headingId}
          className="text-2xl font-semibold tracking-tight text-ink sm:text-[1.75rem]"
        >
          Prove you own this site
        </h2>
        <p className="mt-2 text-base leading-relaxed text-ink-muted">
          Add one small file to your site, then confirm it is in place.
        </p>
        <p className="mt-3 flex flex-wrap items-baseline gap-x-2 gap-y-1 text-sm">
          <span className="text-ink-muted">Site</span>
          <span className="break-all font-mono text-ink">{verification.origin}</span>
        </p>

        <ol className="mt-8 space-y-8">
          <li className="grid grid-cols-[2rem_minmax(0,1fr)] gap-x-3 sm:grid-cols-[2.25rem_minmax(0,1fr)] sm:gap-x-4">
            <span
              aria-hidden="true"
              className="flex h-8 w-8 items-center justify-center rounded-full bg-accent-soft text-sm font-semibold text-accent"
            >
              1
            </span>
            <div className="min-w-0">
              <h3 className="text-base font-semibold text-ink">Publish the file on your site</h3>

              <p className="mt-4 text-sm font-medium text-ink-muted">File path</p>
              <code className="mt-2 block overflow-x-auto rounded-lg border border-line bg-surface-muted px-3.5 py-2.5 font-mono text-sm text-ink">
                {'/.well-known/site-scan-verify.txt'}
              </code>

              <div className="mt-4 flex items-center justify-between gap-3">
                <p className="text-sm font-medium text-ink-muted">File contents</p>
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex h-9 cursor-pointer items-center justify-center rounded-md border border-line-strong bg-surface px-3.5 text-sm font-semibold text-ink transition-colors hover:bg-surface-muted"
                >
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-surface-muted px-3.5 py-2.5 font-mono text-sm leading-relaxed text-ink">
                {verification.fileContent}
              </pre>

              <div className="mt-4 rounded-lg bg-accent-soft px-4 py-3 text-sm leading-relaxed text-ink">
                <p>Next.js/Vite: put the file in public/.well-known/</p>
                <p>Static host: create .well-known/ at the site root</p>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-ink-muted">
                It must return HTTP 200 and must not redirect.
              </p>
            </div>
          </li>

          <li className="grid grid-cols-[2rem_minmax(0,1fr)] gap-x-3 sm:grid-cols-[2.25rem_minmax(0,1fr)] sm:gap-x-4">
            <span
              aria-hidden="true"
              className="flex h-8 w-8 items-center justify-center rounded-full bg-accent-soft text-sm font-semibold text-accent"
            >
              2
            </span>
            <div className="min-w-0">
              <h3 className="text-base font-semibold text-ink">Confirm it is live</h3>
              <p className="mt-2 text-sm leading-relaxed text-ink-muted">
                {expiryDate
                  ? `This request expires on ${expiryDate} (UTC).`
                  : 'This request expires soon.'}
              </p>

              <div className="mt-5 flex flex-col gap-3 sm:flex-row sm:items-center">
                <button
                  type="button"
                  onClick={handleVerify}
                  disabled={actionsDisabled}
                  className={PRIMARY_BUTTON_CLASS}
                >
                  {pendingAction === 'verify' ? 'Checking…' : 'Verify'}
                </button>
                <button
                  type="button"
                  onClick={handleStartOver}
                  disabled={actionsDisabled}
                  className={SECONDARY_BUTTON_CLASS}
                >
                  {pendingAction === 'startOver' ? 'Starting over…' : 'Start over'}
                </button>
              </div>

              <div
                role="status"
                aria-live="polite"
                aria-atomic="true"
                className="mt-4 empty:mt-0"
              >
                {notice ? <p className={noticeClass(notice.tone)}>{notice.text}</p> : null}
              </div>
            </div>
          </li>
        </ol>
      </div>
    </section>
  );
}
