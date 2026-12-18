import { SetMetadata } from '@nestjs/common';
import { type Role } from './roles.js';

export const IS_PUBLIC_KEY = 'orvo:public';
export const ROLES_KEY = 'orvo:roles';
export const ALLOW_PENDING_TOTP_KEY = 'orvo:allow-pending-totp';

/** Opens an endpoint without a session. Everything else answers 401 by default. */
export const Public = (): MethodDecorator & ClassDecorator => SetMetadata(IS_PUBLIC_KEY, true);

/**
 * Requires at least the given role (viewer < operator < admin), so
 * `@Roles('operator')` allows operators and admins. Without `@Roles()` any
 * signed-in user with completed TOTP enrolment may call the endpoint.
 */
export const Roles = (...roles: [Role, ...Role[]]): MethodDecorator & ClassDecorator =>
  SetMetadata(ROLES_KEY, roles);

/**
 * Marks an endpoint as usable before TOTP enrolment is complete. Reserved for
 * the auth endpoints that perform the enrolment; do not use elsewhere.
 */
export const AllowPendingTotp = (): MethodDecorator & ClassDecorator =>
  SetMetadata(ALLOW_PENDING_TOTP_KEY, true);
