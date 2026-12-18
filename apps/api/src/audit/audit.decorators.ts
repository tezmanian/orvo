import { SetMetadata } from '@nestjs/common';

export const AUDIT_OPTIONS_KEY = 'orvo:audit';
export const AUDIT_SKIP_KEY = 'orvo:audit-skip';

export interface AuditOptions {
  /** Action name, e.g. `docker.container_stop`. Default: `<controller>.<handler>`. */
  action?: string;
  /** Target type. Default: the controller name. */
  targetType?: string;
  /** Route parameter that holds the target id. Default: `id`. */
  targetParam?: string;
}

/** Tunes the entry the audit interceptor writes for this endpoint. */
export const Audit = (options: AuditOptions): MethodDecorator =>
  SetMetadata(AUDIT_OPTIONS_KEY, options);

/**
 * Opts a mutating endpoint out of the default audit entry. The reason is
 * mandatory (an empty one throws when the class is loaded) and belongs in
 * review: say who writes the entry instead, or why nothing changes.
 */
export const SkipAudit = (reason: string): MethodDecorator => {
  if (typeof reason !== 'string' || reason.trim() === '') {
    throw new Error('@SkipAudit() needs a non-empty reason');
  }
  return SetMetadata(AUDIT_SKIP_KEY, reason.trim());
};
