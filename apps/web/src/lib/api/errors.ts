/** Base class for everything the API client throws. Messages never contain request data. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly issues: readonly { path: string; message: string }[];

  constructor(
    status: number,
    code: string,
    issues: readonly { path: string; message: string }[] = [],
  ) {
    super(`API request failed (${status} ${code})`);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.issues = issues;
  }
}

/** 401 without a more specific code: there is no (valid) session. */
export class UnauthenticatedError extends ApiError {
  constructor() {
    super(401, 'unauthenticated');
    this.name = 'UnauthenticatedError';
  }
}

/** 429: too many attempts. `retryAfterSeconds` comes from the `Retry-After` header. */
export class RateLimitedError extends ApiError {
  readonly retryAfterSeconds: number | null;

  constructor(retryAfterSeconds: number | null) {
    super(429, 'rate_limited');
    this.name = 'RateLimitedError';
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/** The request never produced an HTTP response (offline, proxy down, ...). */
export class NetworkError extends Error {
  constructor() {
    super('Network request failed');
    this.name = 'NetworkError';
  }
}

/** The server answered, but not in the documented format. */
export class ResponseValidationError extends Error {
  constructor(readonly path: string) {
    super(`Unexpected response format from ${path}`);
    this.name = 'ResponseValidationError';
  }
}

const MESSAGES: Record<string, string> = {
  invalid_credentials: 'Invalid credentials. Check username, password and code.',
  totp_required: 'Enter the 6-digit code from your authenticator app.',
  invalid_setup_token: 'The setup token is invalid or expired. Restart the API to get a new one.',
  not_found: 'Setup is already complete. Please sign in.',
  totp_already_enabled: 'Two-factor authentication is already enabled.',
  totp_not_pending: 'No two-factor enrolment is pending.',
  csrf_rejected: 'The request was rejected. Reload the page and try again.',
  invalid_request: 'Some of the entered values are invalid.',
};

/** Turns any error into text that is safe and useful to show to the user. */
export function describeError(error: unknown): string {
  if (error instanceof RateLimitedError) {
    return error.retryAfterSeconds === null
      ? 'Too many attempts. Please wait a moment and try again.'
      : `Too many attempts. Try again in ${error.retryAfterSeconds} seconds.`;
  }
  if (error instanceof NetworkError) {
    return 'The server cannot be reached. Check your connection and try again.';
  }
  if (error instanceof ResponseValidationError) {
    return 'The server sent an unexpected response.';
  }
  if (error instanceof UnauthenticatedError) {
    return 'Your session has expired. Please sign in again.';
  }
  if (error instanceof ApiError) {
    return (
      MESSAGES[error.code] ??
      (error.status >= 500 ? 'The server failed to process the request.' : 'The request failed.')
    );
  }
  return 'Something went wrong.';
}
