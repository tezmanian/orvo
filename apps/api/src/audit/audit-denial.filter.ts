import {
  type ArgumentsHost,
  Catch,
  ForbiddenException,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import { BaseExceptionFilter } from '@nestjs/core';
import { AuditService } from './audit.service.js';
import { type AuditRequest, isMutatingMethod, routeTemplate } from './audit.interceptor.js';

/**
 * Records denials (SPEC.md: "including denials"). Guards run before
 * interceptors, so a 401/403 raised by `AuthGuard` or `RolesGuard` never
 * reaches `AuditInterceptor`; this filter writes `access.denied` for them and
 * then lets Nest answer exactly as before.
 *
 *  - 403: always (an authenticated user was refused, or a CSRF check failed).
 *  - 401: only for mutating methods; expired sessions make read polling
 *    produce 401 constantly, which would flood the log.
 *
 * Exceptions thrown inside a handler are not recorded here: the interceptor
 * already did (it flags the request as handled). Fail open, like the interceptor.
 */
@Catch(UnauthorizedException, ForbiddenException)
export class AuditDenialFilter extends BaseExceptionFilter {
  private readonly logger = new Logger(AuditDenialFilter.name);

  constructor(private readonly audit: AuditService) {
    super();
  }

  override async catch(
    exception: UnauthorizedException | ForbiddenException,
    host: ArgumentsHost,
  ): Promise<void> {
    if (host.getType() === 'http') {
      const request = host.switchToHttp().getRequest<AuditRequest>();
      const status = exception.getStatus();
      if (!request.auditHandled && (status === 403 || isMutatingMethod(request.method))) {
        const response = exception.getResponse();
        const code =
          typeof response === 'object' && 'code' in response && typeof response.code === 'string'
            ? response.code
            : undefined;
        try {
          await this.audit.record({
            actor: request.user?.id ?? null,
            action: 'access.denied',
            result: 'failure',
            details: {
              method: request.method.toUpperCase(),
              route: routeTemplate(request),
              status,
              reason: code,
            },
          });
        } catch (error) {
          this.logger.error(
            `AUDIT WRITE FAILED action=access.denied error=${
              error instanceof Error ? error.name : 'unknown'
            } (failures so far: ${this.audit.writeFailures})`,
          );
        }
      }
    }
    super.catch(exception, host);
  }
}
