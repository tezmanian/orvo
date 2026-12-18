/*
 * Roles and their hierarchy (ADR 0009, ADR 0010): viewer < operator < admin.
 * `@Roles('operator')` therefore means "operator or admin". The same names and
 * order are used by the executor; change them in both places together.
 */
export const ROLES = ['viewer', 'operator', 'admin'] as const;

export type Role = (typeof ROLES)[number];

export function isRole(value: string): value is Role {
  return (ROLES as readonly string[]).includes(value);
}

/** True if `actual` is at least as privileged as `required`. */
export function roleAtLeast(actual: Role, required: Role): boolean {
  return ROLES.indexOf(actual) >= ROLES.indexOf(required);
}
