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
  'dococd.apikey',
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

/*
 * Docker responses mirror apps/api (docker routes, ExecutorClient schemas).
 * Null lists/maps from the executor (Go nil slices) become empty ones; unknown
 * fields are stripped.
 */

const nullableList = <T extends z.ZodType>(item: T) =>
  z
    .array(item)
    .nullable()
    .transform((value) => value ?? []);
const nullableLabels = z
  .record(z.string(), z.string())
  .nullable()
  .transform((value) => value ?? {});

export const dockerHostListSchema = z.object({ hosts: z.array(z.object({ name: z.string() })) });
export type DockerHostList = z.infer<typeof dockerHostListSchema>;

export const dockerPortSchema = z.object({
  ip: z.string().optional(),
  privatePort: z.number(),
  publicPort: z.number().optional(),
  type: z.string(),
});
export type DockerPort = z.infer<typeof dockerPortSchema>;

export const containerSummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  image: z.string(),
  state: z.string(),
  status: z.string(),
  created: z.string(),
  ports: nullableList(dockerPortSchema),
  labels: nullableLabels,
});
export type ContainerSummary = z.infer<typeof containerSummarySchema>;

export const containerListSchema = z.object({
  containers: nullableList(containerSummarySchema),
  truncated: z.boolean().optional(),
});
export type ContainerList = z.infer<typeof containerListSchema>;

export const containerDetailSchema = z.object({
  id: z.string(),
  name: z.string(),
  image: z.string(),
  created: z.string(),
  state: z.object({
    status: z.string(),
    running: z.boolean(),
    paused: z.boolean(),
    restarting: z.boolean(),
    exitCode: z.number(),
    health: z.string().optional(),
    startedAt: z.string().optional(),
    finishedAt: z.string().optional(),
  }),
  restartPolicy: z.object({ name: z.string(), maximumRetryCount: z.number() }),
  ports: nullableList(dockerPortSchema),
  mounts: nullableList(
    z.object({
      type: z.string(),
      name: z.string().optional(),
      source: z.string(),
      destination: z.string(),
      readWrite: z.boolean(),
    }),
  ),
  networks: nullableList(
    z.object({
      name: z.string(),
      ipAddress: z.string().optional(),
      gateway: z.string().optional(),
    }),
  ),
  labels: nullableLabels,
});
export type ContainerDetail = z.infer<typeof containerDetailSchema>;

export const confirmationSchema = z.object({
  token: z.string().min(1),
  expiresAt: z.string().min(1),
});
export type Confirmation = z.infer<typeof confirmationSchema>;

export const actionResultSchema = z.object({
  id: z.string(),
  action: z.string(),
  state: z.string(),
});
export type ActionResult = z.infer<typeof actionResultSchema>;

/** SSE events of the log stream (`log`, `end`, `error`). */
export const logLineSchema = z.object({
  stream: z.enum(['stdout', 'stderr']),
  ts: z.string().max(64).optional(),
  line: z.string(),
});
export type LogLine = z.infer<typeof logLineSchema>;
export const logEndSchema = z.object({ reason: z.string().max(64) });
export const logErrorSchema = z.object({ code: z.string().max(64) });

export const DOCKER_ACTIONS = ['start', 'stop', 'restart'] as const;
export type DockerAction = (typeof DOCKER_ACTIONS)[number];

/*
 * Host agents (apps/api/src/agents/dto.ts, executor `agentreg` actions). The
 * enrolment token is plaintext and appears only in the create response.
 */

/** Same pattern as the API's `AGENT_NAME_PATTERN` (executor `agentreg.NameRE`). */
export const AGENT_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

export const agentSummarySchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  status: z.enum(['active', 'revoked']),
  enrolledAt: z.string(),
  revokedAt: z.string().optional(),
});
export type AgentSummary = z.infer<typeof agentSummarySchema>;

export const agentListResponseSchema = z.object({
  agents: z.array(agentSummarySchema),
  openTokens: z.number().int().nonnegative(),
});
export type AgentListResponse = z.infer<typeof agentListResponseSchema>;

export const createAgentTokenInputSchema = z
  .object({
    name: z.string().trim().min(1, 'Enter a name').regex(AGENT_NAME_PATTERN, 'Invalid name'),
  })
  .strict();
export type CreateAgentTokenInput = z.infer<typeof createAgentTokenInputSchema>;

export const createAgentTokenResponseSchema = z.object({
  name: z.string().min(1),
  token: z.string().min(1),
  expiresAt: z.string().min(1),
});
export type CreateAgentTokenResponse = z.infer<typeof createAgentTokenResponseSchema>;

export const agentRevokeResponseSchema = z.object({ revoked: z.literal(true) });
export type RevokeResponse = z.infer<typeof agentRevokeResponseSchema>;

/*
 * Plugins (apps/api/src/plugins/dto.ts). Manifest-derived strings are foreign
 * input: they are only ever rendered as text.
 */

export const PLUGIN_STATES = [
  'discovered',
  'invalid',
  'pending-approval',
  'approved',
  'enabled',
  'disabled',
] as const;

export const pluginRuntimeSchema = z.object({
  status: z.enum(['stopped', 'starting', 'running', 'unhealthy', 'backoff', 'failed']),
  restartCount: z.number().int().nonnegative(),
  lastError: z.string().nullable(),
  nextRetryAt: z.string().nullable(),
});
export type PluginRuntime = z.infer<typeof pluginRuntimeSchema>;

export const pluginViewSchema = z.object({
  id: z.string().min(1),
  pluginId: z.string().nullable(),
  name: z.string().nullable(),
  version: z.string().nullable(),
  state: z.enum(PLUGIN_STATES),
  requestedPermissions: z.array(z.string()),
  approvedPermissions: z.array(z.string()).nullable(),
  errors: z.array(z.string()),
  path: z.string(),
  missing: z.boolean(),
  note: z.string().nullable(),
  discoveredAt: z.string(),
  updatedAt: z.string(),
  runtime: pluginRuntimeSchema,
});
export type PluginView = z.infer<typeof pluginViewSchema>;
export type PluginState = PluginView['state'];

export const pluginListResponseSchema = z.object({ plugins: z.array(pluginViewSchema) });
export type PluginListResponse = z.infer<typeof pluginListResponseSchema>;
