import { type CanActivate, type ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { ROLES_KEY } from './decorators.js';
import { insufficientRole, unauthenticated } from './errors.js';
import { type AuthRequest } from './request.js';
import { type Role, roleAtLeast, ROLES } from './roles.js';

/**
 * Enforces `@Roles()` with the hierarchy viewer < operator < admin: the user
 * needs at least the lowest of the listed roles. Endpoints without `@Roles()`
 * are open to every signed-in, fully enrolled user. Registered globally after
 * `AuthGuard`.
 */
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const required = this.reflector.getAllAndOverride<Role[] | undefined>(ROLES_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (!required || required.length === 0) {
      return true;
    }
    const user = context.switchToHttp().getRequest<AuthRequest>().user;
    if (!user) {
      // @Roles() on a @Public() endpoint: fail closed.
      throw unauthenticated();
    }
    const lowest = required.reduce((a, b) => (ROLES.indexOf(a) <= ROLES.indexOf(b) ? a : b));
    if (!roleAtLeast(user.role, lowest)) {
      throw insufficientRole();
    }
    return true;
  }
}
