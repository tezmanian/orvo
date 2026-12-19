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

const CREDENTIAL_STATUS_MESSAGES: Record<number, string> = {
  403: 'You are not allowed to manage credentials.',
  404: 'The credential no longer exists. Reload the list.',
  409: 'A credential with this name already exists, or the entry changed. Reload and try again.',
  502: 'The executor could not process the request. Nothing was changed; try again.',
  504: 'The executor did not answer in time. Reload the list to check the result.',
};

/**
 * Like `describeError`, with fixed texts for the credential endpoints. Never
 * echoes request data or server messages (they could contain a secret).
 */
export function describeCredentialError(error: unknown): string {
  if (
    error instanceof ApiError &&
    !(error instanceof RateLimitedError) &&
    !(error instanceof UnauthenticatedError)
  ) {
    const message = CREDENTIAL_STATUS_MESSAGES[error.status];
    if (message !== undefined) {
      return message;
    }
    if (error.code === 'confirmation_required') {
      return 'The deletion was not confirmed. Start again.';
    }
  }
  return describeError(error);
}

const DOCKER_STATUS_MESSAGES: Record<number, string> = {
  400: 'The request was invalid.',
  403: 'You are not allowed to do this.',
  404: 'The Docker host or container was not found.',
  409: 'The confirmation is missing, expired or already used. Try again.',
  429: 'Too many requests or open log streams. Try again shortly.',
  502: 'The executor or Docker could not process the request.',
  504: 'The executor did not answer in time.',
};

/**
 * Like `describeError`, with fixed texts for the Docker endpoints. Never echoes
 * request data, confirmation tokens, server messages or log lines.
 */
export function describeDockerError(error: unknown): string {
  if (error instanceof RateLimitedError) {
    return DOCKER_STATUS_MESSAGES[429]!;
  }
  if (error instanceof ApiError && !(error instanceof UnauthenticatedError)) {
    const message = DOCKER_STATUS_MESSAGES[error.status];
    if (message !== undefined) return message;
  }
  if (error instanceof Error && error.name === 'InvalidDockerTargetError') {
    return 'The Docker host or container name is invalid.';
  }
  return describeError(error);
}

const AGENT_STATUS_MESSAGES: Record<number, string> = {
  400: 'The request was invalid.',
  403: 'You are not allowed to manage agents.',
  404: 'The agent no longer exists. Reload the list.',
  409: 'The confirmation is missing, expired or already used. Try again.',
  502: 'The executor could not process the request. Try again.',
  504: 'The executor did not answer in time. Reload the list to check the result.',
};

/** Fixed texts for the agent endpoints; never echoes request data or server messages. */
export function describeAgentError(error: unknown): string {
  if (
    error instanceof ApiError &&
    !(error instanceof RateLimitedError) &&
    !(error instanceof UnauthenticatedError)
  ) {
    const message = AGENT_STATUS_MESSAGES[error.status];
    if (message !== undefined) return message;
  }
  return describeError(error);
}

const PLUGIN_STATUS_MESSAGES: Record<number, string> = {
  400: 'The request was invalid.',
  403: 'You are not allowed to manage plugins.',
  404: 'The plugin no longer exists. Rescan or reload the list.',
  409: 'The plugin changed or is not in a state that allows this. Reload the list and check it.',
};

/** Fixed texts for the plugin endpoints; never echoes request data or server messages. */
export function describePluginError(error: unknown): string {
  if (
    error instanceof ApiError &&
    !(error instanceof RateLimitedError) &&
    !(error instanceof UnauthenticatedError)
  ) {
    const message = PLUGIN_STATUS_MESSAGES[error.status];
    if (message !== undefined) return message;
  }
  return describeError(error);
}
