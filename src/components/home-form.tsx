'use client';

import { useId, useState, type FormEvent } from 'react';
import { useRouter } from 'next/navigation';

const FALLBACK_ERROR = 'Something went wrong. Check the address and try again.';
const NETWORK_ERROR = "We couldn't reach the scanner. Please try again.";
const EMPTY_INPUT_ERROR = 'Enter a website address to continue.';

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : undefined;
}

function errorMessageFrom(body: unknown): string | undefined {
  const message = asRecord(body)?.message;
  if (typeof message !== 'string') {
    return undefined;
  }
  const trimmed = message.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function verificationIdFrom(body: unknown): string | undefined {
  const id = asRecord(body)?.id;
  return typeof id === 'string' && id.length > 0 ? id : undefined;
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return undefined;
  }
}

export function HomeForm() {
  const router = useRouter();
  const inputId = useId();
  const hintId = useId();
  const [url, setUrl] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isPending, setIsPending] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isPending) {
      return;
    }

    const trimmedUrl = url.trim();
    if (trimmedUrl.length === 0) {
      setErrorMessage(EMPTY_INPUT_ERROR);
      return;
    }

    setErrorMessage(null);
    setIsPending(true);

    try {
      const response = await fetch('/api/verifications', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: trimmedUrl }),
      });
      const body = await readJson(response);

      if (response.ok) {
        const id = verificationIdFrom(body);
        if (id) {
          router.push('/verify/' + id);
          return;
        }
        setErrorMessage(FALLBACK_ERROR);
      } else {
        setErrorMessage(errorMessageFrom(body) ?? FALLBACK_ERROR);
      }
    } catch {
      setErrorMessage(NETWORK_ERROR);
    }

    setIsPending(false);
  }

  return (
    <form onSubmit={handleSubmit} aria-busy={isPending} className="w-full">
      <label htmlFor={inputId} className="block text-sm font-medium text-ink">
        Website address
      </label>
      <div className="mt-2 flex flex-col gap-3 sm:flex-row">
        <input
          id={inputId}
          name="url"
          type="text"
          inputMode="url"
          autoComplete="url"
          autoCapitalize="none"
          spellCheck={false}
          placeholder="example.com"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          aria-describedby={hintId}
          className="h-12 min-w-0 flex-1 rounded-lg border border-line-strong bg-surface px-4 text-base text-ink shadow-[inset_0_1px_2px_rgba(19,32,31,0.05)] transition-colors placeholder:text-ink-muted focus:border-accent"
        />
        <button
          type="submit"
          disabled={isPending}
          className="inline-flex h-12 w-full cursor-pointer items-center justify-center rounded-lg bg-accent px-6 text-sm font-semibold text-accent-contrast transition-colors hover:bg-accent-strong disabled:cursor-not-allowed disabled:opacity-70 sm:w-auto"
        >
          {isPending ? 'Starting…' : 'Continue'}
        </button>
      </div>
      <p id={hintId} className="mt-2 text-sm text-ink-muted">
        Use the public address of your site, like example.com.
      </p>
      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className="mt-3 empty:mt-0"
      >
        {errorMessage ? (
          <p className="rounded-lg border border-danger-line bg-danger-surface px-4 py-3 text-sm leading-relaxed text-danger-ink">
            {errorMessage}
          </p>
        ) : null}
      </div>
    </form>
  );
}
