import {
  type CallHandler,
  type ExecutionContext,
  HttpException,
  Injectable,
  Logger,
  type NestInterceptor,
  RequestMethod,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { type Observable, catchError, concatMap, from, throwError } from 'rxjs';
import { type AuthRequest } from '../auth/request.js';
import { AUDIT_OPTIONS_KEY, AUDIT_SKIP_KEY, type AuditOptions } from './audit.decorators.js';
import { AuditService } from './audit.service.js';

/** Request shape used by the audit code (no dependency on Express types). */
export interface AuditRequest extends AuthRequest {
  route?: { path?: unknown };
  params?: Record<string, unknown>;
  body?: unknown;
  /** Set once the interceptor ran: the request got past all guards. */
  auditHandled?: boolean;
}

const METHOD_METADATA = 'method';
const HTTP_CODE_METADATA = '__httpCode__';
const MUTATING = new Set([
  RequestMethod.POST,
  RequestMethod.PUT,
  RequestMethod.PATCH,
  RequestMethod.DELETE,
]);
const MAX_BODY_KEYS = 50;
const MAX_KEY_LENGTH = 64;

/** `DockerContainersController` -> `docker_containers`, `stopContainer` -> `stop_container`. */
export function snake(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
}

export function isMutatingMethod(method: string): boolean {
  return ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase());
}

/** Key names of a JSON body, never values: values may contain secrets. */
export function bodyKeys(body: unknown): string[] | undefined {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    return undefined;
  }
  return Object.keys(body)
    .slice(0, MAX_BODY_KEYS)
    .map((key) => key.slice(0, MAX_KEY_LENGTH));
}

export function routeTemplate(request: AuditRequest): string | undefined {
  const path = request.route?.path;
  return typeof path === 'string' ? path : undefined;
}

/**
 * Audits every mutating endpoint (POST, PUT, PATCH, DELETE) by default, with
 * result `success` for a normal answer and `failure` when the handler throws
 * (the exception is rethrown unchanged). Opt out with `@SkipAudit('reason')`.
 * Rejections by guards happen before interceptors; the `AuditDenialFilter`
 * records those.
 *
 * Fail open (ADR 0012): the entry is written after the handler ran, so
 * failing the request would not undo the action. A write failure is logged
 * loudly (without details) and counted by `AuditService`.
 */
@Injectable()
export class AuditInterceptor implements NestInterceptor {
  private readonly logger = new Logger(AuditInterceptor.name);

  constructor(
    private readonly reflector: Reflector,
    private readonly audit: AuditService,
  ) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    if (context.getType() !== 'http') {
      return next.handle();
    }
    const request = context.switchToHttp().getRequest<AuditRequest>();
    request.auditHandled = true;
    const handler = context.getHandler();
    const method = Reflect.getMetadata(METHOD_METADATA, handler) as RequestMethod | undefined;
    const mutating = method !== undefined ? MUTATING.has(method) : isMutatingMethod(request.method);
    if (!mutating || this.reflector.get(AUDIT_SKIP_KEY, handler) !== undefined) {
      return next.handle();
    }

    const options = this.reflector.get<AuditOptions | undefined>(AUDIT_OPTIONS_KEY, handler) ?? {};
    const controller = context.getClass().name.replace(/Controller$/, '');
    const action = options.action ?? `${snake(controller)}.${snake(handler.name)}`;
    const targetId = request.params?.[options.targetParam ?? 'id'];
    const base = {
      actor: request.user?.id ?? null,
      action,
      target:
        typeof targetId === 'string' && targetId !== ''
          ? { type: options.targetType ?? snake(controller), id: targetId.slice(0, 200) }
          : null,
    };
    const baseDetails = {
      method: request.method.toUpperCase(),
      route: routeTemplate(request),
      bodyKeys: bodyKeys(request.body),
    };
    const successStatus =
      (Reflect.getMetadata(HTTP_CODE_METADATA, handler) as number | undefined) ??
      (request.method.toUpperCase() === 'POST' ? 201 : 200);

    let recorded = false;
    return next.handle().pipe(
      concatMap(async (value: unknown) => {
        if (!recorded) {
          recorded = true;
          await this.write({
            ...base,
            result: 'success',
            details: { ...baseDetails, status: successStatus },
          });
        }
        return value;
      }),
      catchError((error: unknown) => {
        if (recorded) {
          return throwError(() => error);
        }
        recorded = true;
        const status = error instanceof HttpException ? error.getStatus() : 500;
        return from(
          this.write({ ...base, result: 'failure', details: { ...baseDetails, status } }),
        ).pipe(concatMap(() => throwError(() => error)));
      }),
    );
  }

  private async write(input: Parameters<AuditService['record']>[0]): Promise<void> {
    try {
      await this.audit.record(input);
    } catch (error) {
      // Only the action and the error type: details could carry request data.
      this.logger.error(
        `AUDIT WRITE FAILED action=${input.action} result=${input.result} error=${
          error instanceof Error ? error.name : 'unknown'
        } (failures so far: ${this.audit.writeFailures})`,
      );
    }
  }
}
