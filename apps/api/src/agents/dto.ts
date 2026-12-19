import { z } from 'zod';

export { parseInput } from '../credentials/dto.js';

/** Same pattern as the executor's `agentreg.NameRE` (1..63 characters). */
export const AGENT_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
/** Same pattern as the executor's `pki.ValidAgentID` (16 random bytes, hex). */
export const AGENT_ID_PATTERN = /^[0-9a-f]{32}$/;

export const createTokenSchema = z
  .object({ name: z.string().min(1).max(63).regex(AGENT_NAME_PATTERN, 'invalid name') })
  .strict();

export const revokeSchema = z.object({ confirm: z.literal(true) }).strict();

export const agentIdSchema = z.string().regex(AGENT_ID_PATTERN, 'invalid id');
