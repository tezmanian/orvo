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
