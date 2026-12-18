import { z } from 'zod';

/*
 * Response schemas mirror apps/api (auth.service.ts). Everything coming from
 * the server is validated; unknown fields are stripped.
 */

export const meResponseSchema = z.object({
  id: z.string().min(1),
  username: z.string().min(1),
  role: z.string().min(1),
  totpEnabled: z.boolean(),
  totpEnrollmentRequired: z.boolean(),
  csrfToken: z.string().min(1),
});
export type MeResponse = z.infer<typeof meResponseSchema>;

export const setupResponseSchema = z.object({
  id: z.string().min(1),
  username: z.string().min(1),
  role: z.string().min(1),
});
export type SetupResponse = z.infer<typeof setupResponseSchema>;

export const totpEnrollResponseSchema = z.object({
  secret: z.string().min(1),
  otpauthUri: z.string().startsWith('otpauth://'),
});
export type TotpEnrollResponse = z.infer<typeof totpEnrollResponseSchema>;

/** Error body of the API: `{ statusCode, code, message, issues? }`. All fields optional on purpose. */
export const apiErrorBodySchema = z.object({
  code: z.string().optional(),
  issues: z.array(z.object({ path: z.string(), message: z.string() })).optional(),
});

/*
 * Input rules - the same as the API's DTOs (apps/api/src/auth/dto.ts), so forms
 * can reject bad input before sending it.
 */

export const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 1024;

export const totpCodeSchema = z
  .string()
  .trim()
  .regex(/^\d{6}$/, 'Enter the 6-digit code');

export const setupInputSchema = z.object({
  token: z.string().trim().min(1, 'Enter the setup token').max(256),
  username: z
    .string()
    .trim()
    .min(3, 'At least 3 characters')
    .max(64, 'At most 64 characters')
    .regex(/^[A-Za-z0-9._-]+$/, 'Only letters, digits, ".", "_" and "-"'),
  password: z
    .string()
    .min(MIN_PASSWORD_LENGTH, `At least ${MIN_PASSWORD_LENGTH} characters`)
    .max(MAX_PASSWORD_LENGTH, 'Too long'),
});
export type SetupInput = z.infer<typeof setupInputSchema>;

export const loginInputSchema = z.object({
  username: z.string().trim().min(1, 'Enter your username').max(64),
  password: z.string().min(1, 'Enter your password').max(MAX_PASSWORD_LENGTH),
  totpCode: totpCodeSchema.optional(),
});
export type LoginInput = z.infer<typeof loginInputSchema>;

/*
 * Credentials (apps/api/src/credentials/dto.ts). The API is write-only: no
 * response ever contains a secret, and unknown fields are stripped here too.
 */

export const CREDENTIAL_TYPES = [
  'proxmox.token',
  'docker.endpoint',
  'unifi.login',
  'tailscale.apikey',
  'kubeconfig',
] as const;
export type CredentialType = (typeof CREDENTIAL_TYPES)[number];

const KIB = 1024;
/** Same limits as the API and the executor: 96 KiB for kubeconfigs, 8 KiB otherwise. */
export const KUBECONFIG_MAX_BYTES = 96 * KIB;
export const DEFAULT_SECRET_MAX_BYTES = 8 * KIB;

/** Same pattern as the API's `NAME_PATTERN` (executor `credstore.NameRE`). */
export const CREDENTIAL_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;

export const credentialMetadataSchema = z.object({
  id: z.string().min(1),
  type: z.string().min(1),
  name: z.string().min(1),
  created: z.string(),
  updated: z.string(),
});
export type CredentialMetadata = z.infer<typeof credentialMetadataSchema>;

export const credentialListResponseSchema = z.object({
  entries: z.array(credentialMetadataSchema),
});

export const credentialDeleteResponseSchema = z.object({ deleted: z.literal(true) });

function byteLength(value: string): number {
  return new TextEncoder().encode(value).length;
}

export const credentialTypeSchema = z.enum(CREDENTIAL_TYPES);

export const createCredentialInputSchema = z
  .object({
    type: credentialTypeSchema,
    name: z.string().trim().min(1, 'Enter a name').regex(CREDENTIAL_NAME_PATTERN, 'Invalid name'),
    secret: z.string().min(1, 'Enter the secret'),
  })
  .superRefine((value, ctx) => {
    const limit = value.type === 'kubeconfig' ? KUBECONFIG_MAX_BYTES : DEFAULT_SECRET_MAX_BYTES;
    if (byteLength(value.secret) > limit) {
      ctx.addIssue({ code: 'custom', path: ['secret'], message: 'The secret is too large' });
    }
  });
export type CreateCredentialInput = z.infer<typeof createCredentialInputSchema>;

/** The type of an existing entry is not known here; the API/executor enforce the exact limit. */
export const replaceCredentialInputSchema = z
  .object({ secret: z.string().min(1, 'Enter the secret') })
  .superRefine((value, ctx) => {
    if (byteLength(value.secret) > KUBECONFIG_MAX_BYTES) {
      ctx.addIssue({ code: 'custom', path: ['secret'], message: 'The secret is too large' });
    }
  });
export type ReplaceCredentialInput = z.infer<typeof replaceCredentialInputSchema>;
