import { z } from 'zod';
import { fieldName, identifier, label } from './identifier.js';

/**
 * Restricted form schema for action inputs. Deliberately NOT arbitrary JSON
 * Schema: only the field types below exist. There is no `secret` type -
 * secret values never pass through plugins or the API (ADR 0002); use
 * `credentialRef` to select an entry of the executor's credential store.
 */
const base = {
  name: fieldName,
  label,
  description: z.string().max(300).optional(),
  required: z.boolean().default(false),
};

export const stringFieldSchema = z
  .object({
    ...base,
    type: z.literal('string'),
    default: z.string().max(1000).optional(),
    minLength: z.number().int().min(0).max(1000).optional(),
    maxLength: z.number().int().min(1).max(1000).optional(),
  })
  .strict();

export const numberFieldSchema = z
  .object({
    ...base,
    type: z.literal('number'),
    default: z.number().optional(),
    min: z.number().optional(),
    max: z.number().optional(),
    integer: z.boolean().default(false),
  })
  .strict();

export const booleanFieldSchema = z
  .object({
    ...base,
    type: z.literal('boolean'),
    default: z.boolean().optional(),
  })
  .strict();

export const selectFieldSchema = z
  .object({
    ...base,
    type: z.literal('select'),
    options: z
      .array(z.object({ value: z.string().min(1).max(100), label }).strict())
      .min(1)
      .max(100),
    default: z.string().max(100).optional(),
  })
  .strict();

/** Selects an existing credential store entry by id; never carries the secret. */
export const credentialRefFieldSchema = z
  .object({
    ...base,
    type: z.literal('credentialRef'),
    /** Optional filter on the credential kind, e.g. `tailscale.authkey`. */
    credentialKind: identifier.optional(),
  })
  .strict();

export const inputFieldSchema = z.discriminatedUnion('type', [
  stringFieldSchema,
  numberFieldSchema,
  booleanFieldSchema,
  selectFieldSchema,
  credentialRefFieldSchema,
]);

export const inputSchema = z
  .object({ fields: z.array(inputFieldSchema).max(30).default([]) })
  .strict();

export type InputField = z.infer<typeof inputFieldSchema>;
export type InputSchema = z.infer<typeof inputSchema>;
