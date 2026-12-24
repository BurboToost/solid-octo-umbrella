export type VerificationFailureReason =
  | 'http_error'
  | 'redirected'
  | 'file_too_large'
  | 'content_mismatch'
  | 'blocked_target'
  | 'tls_error'
  | 'timeout'
  | 'unreachable';

export const VERIFICATION_FAILURE_MESSAGES: Record<VerificationFailureReason, string> = {
  http_error: 'The verification file must return HTTP 200.',
  redirected: 'The verification file must be served directly with HTTP 200 and no redirect.',
  file_too_large: 'The verification file is larger than 1 KB.',
  content_mismatch:
    'We fetched the verification file, but its contents did not match this verification code.',
  blocked_target: 'This address points to a local or private host, so it cannot be verified.',
  tls_error: 'We could not establish a secure connection to this site.',
  timeout: 'The site took too long to respond. Try again in a moment.',
  unreachable: 'We could not reach the verification file on this site.',
};
