import {
  ForbiddenException,
  HttpException,
  HttpStatus,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';

/*
 * Auth errors carry a stable machine-readable `code`. Messages are generic on
 * purpose (no user enumeration) and never contain request data.
 */
function body(statusCode: number, code: string, message: string) {
  return { statusCode, code, message };
}

export const unauthenticated = (): UnauthorizedException =>
  new UnauthorizedException(body(401, 'unauthenticated', 'Authentication required'));

export const invalidCredentials = (): UnauthorizedException =>
  new UnauthorizedException(body(401, 'invalid_credentials', 'Invalid credentials'));

export const totpRequired = (): UnauthorizedException =>
  new UnauthorizedException(body(401, 'totp_required', 'A TOTP code is required'));

export const totpEnrollmentRequired = (): ForbiddenException =>
  new ForbiddenException(
    body(403, 'totp_enrollment_required', 'Two-factor enrolment is required first'),
  );

export const csrfRejected = (): ForbiddenException =>
  new ForbiddenException(body(403, 'csrf_rejected', 'CSRF check failed'));

export const insufficientRole = (): ForbiddenException =>
  new ForbiddenException(body(403, 'insufficient_role', 'Insufficient permissions'));

export const setupDisabled = (): NotFoundException =>
  new NotFoundException(body(404, 'not_found', 'Not found'));

export const invalidSetupToken = (): ForbiddenException =>
  new ForbiddenException(body(403, 'invalid_setup_token', 'Invalid or expired setup token'));

export class RateLimitedException extends HttpException {
  constructor(readonly retryAfterSeconds: number) {
    super(
      body(429, 'rate_limited', 'Too many attempts, try again later'),
      HttpStatus.TOO_MANY_REQUESTS,
    );
  }
}
