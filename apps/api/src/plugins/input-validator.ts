import { type InputField, type InputSchema } from '@orvo/plugin-sdk';
import { z } from 'zod';

/** Upper bound for one string value, also when the manifest declares none. */
const DEFAULT_MAX_STRING = 1000;
const CREDENTIAL_REF = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

/** A manifest input schema uses something the core cannot validate; the action is not offered. */
export class UnsupportedInputSchemaError extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = 'UnsupportedInputSchemaError';
  }
}

function fieldValidator(field: InputField): z.ZodType {
  switch (field.type) {
    case 'string': {
      const max = Math.min(field.maxLength ?? DEFAULT_MAX_STRING, DEFAULT_MAX_STRING);
      const min = field.minLength ?? 0;
      if (min > max) throw new UnsupportedInputSchemaError(`field '${field.name}': min > max`);
      return z.string().min(min).max(max);
    }
    case 'number': {
      if (field.min !== undefined && field.max !== undefined && field.min > field.max) {
        throw new UnsupportedInputSchemaError(`field '${field.name}': min > max`);
      }
      let schema = z.number().finite();
      if (field.integer) schema = schema.int();
      if (field.min !== undefined) schema = schema.min(field.min);
      if (field.max !== undefined) schema = schema.max(field.max);
      return schema;
    }
    case 'boolean':
      return z.boolean();
    case 'select': {
      const values = field.options.map((o) => o.value);
      return z.enum(values as [string, ...string[]]);
    }
    case 'credentialRef':
      // Only the id of a credential store entry; never a secret value (ADR 0002).
      return z.string().regex(CREDENTIAL_REF);
    default: {
      // A new field type in the SDK without a validator here must not pass input through.
      const unknown: never = field;
      throw new UnsupportedInputSchemaError(
        `unsupported field type '${(unknown as { type: string }).type}'`,
      );
    }
  }
}

/**
 * Turns a manifest input schema into a strict validator: unknown fields are
 * rejected, required fields must be present, defaults are filled in. Throws
 * `UnsupportedInputSchemaError` if any field cannot be validated, so the
 * registry never offers an action whose input would pass unchecked.
 */
export function buildInputValidator(
  schema: InputSchema | undefined,
): z.ZodType<Record<string, unknown>> {
  const shape: Record<string, z.ZodType> = {};
  for (const field of schema?.fields ?? []) {
    if (field.name in shape) throw new UnsupportedInputSchemaError('duplicate field name');
    let validator = fieldValidator(field);
    const fallback = 'default' in field ? field.default : undefined;
    if (fallback !== undefined) {
      validator = validator.default(fallback);
    } else if (!field.required) {
      validator = validator.optional();
    }
    shape[field.name] = validator;
  }
  return z.object(shape).strict() as unknown as z.ZodType<Record<string, unknown>>;
}
