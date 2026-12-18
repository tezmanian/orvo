import { z } from 'zod';

/** Lowercase, dot-separated identifier, e.g. `docker.container`. */
export const identifier = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)*$/, 'lowercase, dot-separated identifier');

/** Identifier for fields inside a form or table (camelCase allowed). */
export const fieldName = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-zA-Z][a-zA-Z0-9_]*$/, 'letters, digits and underscores, starting with a letter');

export const label = z.string().min(1).max(80);
