// @vitest-environment jsdom
import type { AnchorHTMLAttributes, ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { HomeForm } from '@/components/home-form';
import { VerifyPanel } from '@/components/verify-panel';
import HomePage from '@/app/page';
import NotFound from '@/app/not-found';
import VerifyPage from '@/app/verify/[id]/page';
import type {
  PendingVerificationDto,
  VerifiedVerificationDto,
} from '@/lib/verification/api-types';

const { push, refresh, notFound, cookies, getVerificationService } = vi.hoisted(() => ({
  push: vi.fn(),
  refresh: vi.fn(),
  notFound: vi.fn(() => {
    throw new Error('NEXT_NOT_FOUND');
  }),
  cookies: vi.fn(),
  getVerificationService: vi.fn(),
}));

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push, refresh }),
  notFound,
}));

vi.mock('next/headers', () => ({ cookies }));

vi.mock('@/server/container', () => ({ getVerificationService }));

vi.mock('next/link', () => ({
  default: ({
    href,
    children,
    ...rest
  }: { href: string; children: ReactNode } & AnchorHTMLAttributes<HTMLAnchorElement>) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));

const fetchMock = vi.fn();

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function textResponse(body: string, status: number): Response {
  return new Response(body, { status, headers: { 'Content-Type': 'text/plain' } });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const VERIFY_ID = '00000000-0000-4000-8000-000000000001';
const VERIFIED_SITE_ID = '00000000-0000-4000-8000-000000000002';
const NEW_VERIFY_ID = '00000000-0000-4000-8000-000000000003';
const MISSING_VERIFY_ID = '00000000-0000-4000-8000-000000000004';

const pendingVerification: PendingVerificationDto = {
  id: VERIFY_ID,
  status: 'pending',
  origin: 'https://example.com',
  filePath: '/.well-known/site-scan-verify.txt',
  fileContent: 'site-scan-verify=TOKEN\n',
  expiresAt: '2026-12-26T10:00:00.000Z',
};

const verifiedVerification: VerifiedVerificationDto = {
  id: VERIFY_ID,
  status: 'verified',
  origin: 'https://example.com',
  verifiedUntil: '2027-01-23T10:00:00.000Z',
};

beforeEach(() => {
  fetchMock.mockReset();
  push.mockReset();
  refresh.mockReset();
  notFound.mockClear();
  cookies.mockReset();
  getVerificationService.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  delete (navigator as unknown as { clipboard?: unknown }).clipboard;
});

describe('HomeForm', () => {
  it('posts the entered address and navigates to the pending verification', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          id: VERIFY_ID,
          status: 'pending',
          origin: 'https://example.com',
          filePath: '/.well-known/site-scan-verify.txt',
          fileContent: 'site-scan-verify=TOKEN\n',
          expiresAt: '2026-12-26T10:00:00.000Z',
        },
        201,
      ),
    );
    render(<HomeForm />);

    const input = screen.getByLabelText('Website address');
    expect(input).toHaveAttribute('placeholder', 'example.com');
    await user.type(input, 'example.com');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    await waitFor(() =>
      expect(push).toHaveBeenCalledWith(`/verify/${VERIFY_ID}`),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith('/api/verifications', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'example.com' }),
    });
  });

  it('navigates to the verify page when the response is an existing verified site', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          id: VERIFIED_SITE_ID,
          status: 'verified',
          origin: 'https://example.com',
          verifiedUntil: '2027-01-23T10:00:00.000Z',
        },
        200,
      ),
    );
    render(<HomeForm />);

    await user.type(screen.getByLabelText('Website address'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    await waitFor(() =>
      expect(push).toHaveBeenCalledWith(`/verify/${VERIFIED_SITE_ID}`),
    );
  });

  it('shows the server message when the request is rejected', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          error: 'invalid_url',
          message: 'Enter a full website address, such as https://example.com.',
        },
        400,
      ),
    );
    render(<HomeForm />);

    await user.type(screen.getByLabelText('Website address'), 'not a url');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(
      await screen.findByText('Enter a full website address, such as https://example.com.'),
    ).toBeInTheDocument();
    expect(push).not.toHaveBeenCalled();
  });

  it('falls back to a plain error when the error body has no message', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: 'server_error' }, 500));
    render(<HomeForm />);

    await user.type(screen.getByLabelText('Website address'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(
      await screen.findByText('Something went wrong. Check the address and try again.'),
    ).toBeInTheDocument();
    expect(push).not.toHaveBeenCalled();
  });

  it('falls back to a plain error when the error body is not JSON', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(textResponse('upstream exploded', 502));
    render(<HomeForm />);

    await user.type(screen.getByLabelText('Website address'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(
      await screen.findByText('Something went wrong. Check the address and try again.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(
      'Something went wrong. Check the address and try again.',
    );
  });

  it("shows a calm message when the scanner can't be reached", async () => {
    const user = userEvent.setup();
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    render(<HomeForm />);

    await user.type(screen.getByLabelText('Website address'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    expect(
      await screen.findByText("We couldn't reach the scanner. Please try again."),
    ).toBeInTheDocument();
    expect(push).not.toHaveBeenCalled();
  });

  it('disables the submit button while the request is pending', async () => {
    const user = userEvent.setup();
    const pending = deferred<Response>();
    fetchMock.mockReturnValueOnce(pending.promise);
    render(<HomeForm />);

    await user.type(screen.getByLabelText('Website address'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Continue' }));

    const busyButton = screen.getByRole('button', { name: /starting/i });
    expect(busyButton).toBeDisabled();

    pending.resolve(
      jsonResponse(
        { id: VERIFY_ID, status: 'pending', origin: 'https://example.com' },
        201,
      ),
    );
    await waitFor(() =>
      expect(push).toHaveBeenCalledWith(`/verify/${VERIFY_ID}`),
    );
  });
});

describe('VerifyPanel (pending)', () => {
  it('shows the origin, file path, file contents, hints, expiry, and actions', () => {
    render(<VerifyPanel verification={pendingVerification} />);

    expect(screen.getByRole('heading', { level: 2 })).toBeInTheDocument();
    expect(screen.getByText('https://example.com')).toBeInTheDocument();

    const path = screen.getByText('/.well-known/site-scan-verify.txt');
    expect(path.tagName).toBe('CODE');

    const pre = screen.getByText(/site-scan-verify=TOKEN/);
    expect(pre.tagName).toBe('PRE');
    expect(pre.textContent).toBe('site-scan-verify=TOKEN\n');

    expect(
      screen.getByText('Next.js/Vite: put the file in public/.well-known/'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('Static host: create .well-known/ at the site root'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('It must return HTTP 200 and must not redirect.'),
    ).toBeInTheDocument();

    expect(screen.getByText(/December 26, 2026/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Verify' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Start over' })).toBeEnabled();
    expect(screen.getByRole('status')).toBeEmptyDOMElement();
  });

  it('copies the file contents and shows a Copied state', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Copy' }));

    expect(writeText).toHaveBeenCalledWith('site-scan-verify=TOKEN\n');
    expect(await screen.findByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });

  it('handles a missing clipboard without crashing', async () => {
    const user = userEvent.setup();
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Copy' }));

    expect(
      await screen.findByText(/clipboard/i),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument();
  });

  it('handles a rejected clipboard write without crashing', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockRejectedValue(new Error('denied'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Copy' }));

    expect(await screen.findByText(/clipboard/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument();
  });

  it('verifies the site and refreshes the page on success', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        verified: true,
        id: VERIFY_ID,
        origin: 'https://example.com',
        verifiedUntil: '2027-01-23T10:00:00.000Z',
      }),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    await waitFor(() => expect(refresh).toHaveBeenCalledTimes(1));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(`/api/verifications/${VERIFY_ID}/check`, {
      method: 'POST',
    });
    expect(push).not.toHaveBeenCalled();
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it('shows the failure message and does not refresh when verification fails', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        verified: false,
        reason: 'content_mismatch',
        message: 'The file was found, but its contents did not match this verification code.',
      }),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    expect(
      await screen.findByText(
        'The file was found, but its contents did not match this verification code.',
      ),
    ).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
    expect(screen.getByRole('status')).toHaveTextContent(
      'The file was found, but its contents did not match this verification code.',
    );
  });

  it('shows the rate-limit message with the retry delay on 429', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          error: 'rate_limited',
          message: 'Too many requests. Try again later.',
          retryAfterSeconds: 120,
        },
        429,
      ),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    const status = screen.getByRole('status');
    await waitFor(() =>
      expect(status).toHaveTextContent('Too many requests. Try again later.'),
    );
    expect(status).toHaveTextContent('Retry in 120 seconds.');
    expect(refresh).not.toHaveBeenCalled();
  });

  it('shows a retry hint on 429 without a retry-after value', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        { error: 'rate_limited', message: 'Too many requests. Try again later.' },
        429,
      ),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    const status = screen.getByRole('status');
    await waitFor(() =>
      expect(status).toHaveTextContent('Too many requests. Try again later.'),
    );
    expect(status).toHaveTextContent('Retry in a moment.');
    expect(refresh).not.toHaveBeenCalled();
  });

  it('shows the busy message and retry hint on 503', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          error: 'busy',
          message: 'Verification is busy right now. Try again in a moment.',
          retryAfterSeconds: 5,
        },
        503,
      ),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    const status = screen.getByRole('status');
    await waitFor(() =>
      expect(status).toHaveTextContent('Verification is busy right now. Try again in a moment.'),
    );
    expect(status).toHaveTextContent('Retry in 5 seconds.');
    expect(refresh).not.toHaveBeenCalled();
  });

  it('shows the plain in-progress message on 409', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          error: 'check_in_progress',
          message: 'A verification check is already in progress. Try again in a moment.',
        },
        409,
      ),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    expect(
      await screen.findByText('A check is already running. Wait a few seconds and try again.'),
    ).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('shows the server message on 404', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        { error: 'not_found', message: 'Verification request not found.' },
        404,
      ),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    expect(await screen.findByText('Verification request not found.')).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('shows the server message on 410', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          error: 'expired',
          message: 'This verification request has expired. Start over to create a new one.',
        },
        410,
      ),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    expect(
      await screen.findByText(
        'This verification request has expired. Start over to create a new one.',
      ),
    ).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('falls back to a reload prompt when a 404/410 has no message', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: 'not_found' }, 404));
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    expect(
      await screen.findByText('Reload the page or start again from the beginning.'),
    ).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('shows a calm retry message when the check request cannot reach the server', async () => {
    const user = userEvent.setup();
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    expect(
      await screen.findByText(
        "We couldn't reach the scanner. Check your connection and try again.",
      ),
    ).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('disables both actions while a check is pending', async () => {
    const user = userEvent.setup();
    const pending = deferred<Response>();
    fetchMock.mockReturnValueOnce(pending.promise);
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Verify' }));

    expect(screen.getByRole('button', { name: /checking/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Start over' })).toBeDisabled();

    pending.resolve(
      jsonResponse({ verified: false, reason: 'unreachable', message: 'Could not reach it.' }),
    );
    expect(await screen.findByText('Could not reach it.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Verify' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Start over' })).toBeEnabled();
  });

  it('starts over with the same origin and navigates to the new challenge', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          id: NEW_VERIFY_ID,
          status: 'pending',
          origin: 'https://example.com',
          filePath: '/.well-known/site-scan-verify.txt',
          fileContent: 'site-scan-verify=NEW\n',
          expiresAt: '2026-12-26T11:00:00.000Z',
        },
        201,
      ),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Start over' }));

    await waitFor(() =>
      expect(push).toHaveBeenCalledWith(`/verify/${NEW_VERIFY_ID}`),
    );
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith('/api/verifications', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com', startOver: true }),
    });
  });

  it('shows an error and stays put when starting over is rate limited', async () => {
    const user = userEvent.setup();
    fetchMock.mockResolvedValueOnce(
      jsonResponse(
        {
          error: 'rate_limited',
          message: 'Too many requests. Try again later.',
          retryAfterSeconds: 600,
        },
        429,
      ),
    );
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Start over' }));

    const status = screen.getByRole('status');
    await waitFor(() =>
      expect(status).toHaveTextContent('Too many requests. Try again later.'),
    );
    expect(status).toHaveTextContent('Retry in 600 seconds.');
    expect(push).not.toHaveBeenCalled();
    expect(refresh).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Start over' })).toBeEnabled();
  });

  it('shows a calm message when starting over cannot reach the server', async () => {
    const user = userEvent.setup();
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    render(<VerifyPanel verification={pendingVerification} />);

    await user.click(screen.getByRole('button', { name: 'Start over' }));

    expect(
      await screen.findByText(
        "We couldn't reach the scanner. Check your connection and try again.",
      ),
    ).toBeInTheDocument();
    expect(push).not.toHaveBeenCalled();
  });
});

describe('VerifyPanel (verified)', () => {
  it('shows the verified state with the origin, date, and next-milestone note', () => {
    render(<VerifyPanel verification={verifiedVerification} />);

    expect(
      screen.getByRole('heading', { level: 2, name: 'Ownership verified' }),
    ).toBeInTheDocument();
    expect(screen.getByText('https://example.com')).toBeInTheDocument();
    expect(screen.getByText(/Verified until January 23, 2027/)).toBeInTheDocument();
    expect(screen.getByText(/next milestone/i)).toBeInTheDocument();

    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    expect(screen.queryByText('/.well-known/site-scan-verify.txt')).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('Home page', () => {
  it('presents the brand, purpose, authorized-use line, form, and scope lists', () => {
    render(<HomePage />);

    const headings = screen.getAllByRole('heading', { level: 1 });
    expect(headings).toHaveLength(1);
    expect(headings[0]).toHaveTextContent('Solid Octo Umbrella');
    expect(
      screen.getByText(
        'Prove you own a website before running a safe, authorized security check.',
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText('Only enter a site you own or have written permission to test.'),
    ).toBeInTheDocument();
    expect(screen.getByLabelText('Website address')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'What it checks' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'What it never does' })).toBeInTheDocument();
    expect(screen.getByText(/headers and HTTPS/i)).toBeInTheDocument();
    expect(screen.getByText(/brute force/i)).toBeInTheDocument();
    expect(screen.getByText(/data extraction/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /scan/i })).not.toBeInTheDocument();
  });
});

describe('Not-found page', () => {
  it('shows the calm missing-or-expired message and a link home', () => {
    render(<NotFound />);

    const headings = screen.getAllByRole('heading', { level: 1 });
    expect(headings).toHaveLength(1);
    expect(headings[0]).toHaveTextContent('This page is missing or has expired.');
    const link = screen.getByRole('link', { name: 'Start again' });
    expect(link).toHaveAttribute('href', '/');
    expect(screen.queryByText(/error|stack|database/i)).not.toBeInTheDocument();
  });
});

describe('Verify page', () => {
  it('loads the verification for the session cookie and renders the panel', async () => {
    cookies.mockResolvedValueOnce({
      get: vi.fn(() => ({ value: 'session-secret' })),
    });
    getVerificationService.mockReturnValueOnce({
      getForSession: vi.fn().mockResolvedValueOnce(pendingVerification),
    });

    const element = await VerifyPage({
      params: Promise.resolve({ id: VERIFY_ID }),
    });
    render(element);

    expect(cookies).toHaveBeenCalledTimes(1);
    expect(getVerificationService).toHaveBeenCalledTimes(1);
    const service = getVerificationService.mock.results[0]!.value as {
      getForSession: ReturnType<typeof vi.fn>;
    };
    expect(service.getForSession).toHaveBeenCalledWith({
      id: VERIFY_ID,
      sessionSecret: 'session-secret',
    });
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
      'Website verification',
    );
    expect(screen.getByText('/.well-known/site-scan-verify.txt')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /home/i })).toHaveAttribute('href', '/');
    expect(notFound).not.toHaveBeenCalled();
  });

  it('passes an undefined secret when the session cookie is missing', async () => {
    cookies.mockResolvedValueOnce({ get: vi.fn(() => undefined) });
    getVerificationService.mockReturnValueOnce({
      getForSession: vi.fn().mockResolvedValueOnce(null),
    });

    await expect(
      VerifyPage({ params: Promise.resolve({ id: MISSING_VERIFY_ID }) }),
    ).rejects.toThrow('NEXT_NOT_FOUND');

    const service = getVerificationService.mock.results[0]!.value as {
      getForSession: ReturnType<typeof vi.fn>;
    };
    expect(service.getForSession).toHaveBeenCalledWith({
      id: MISSING_VERIFY_ID,
      sessionSecret: undefined,
    });
    expect(notFound).toHaveBeenCalledTimes(1);
  });
});
