import { ApiClient } from './client';
import {
  agentListResponseSchema,
  agentRevokeResponseSchema,
  createAgentTokenResponseSchema,
  type AgentListResponse,
  type CreateAgentTokenInput,
  type CreateAgentTokenResponse,
} from './schemas';

/** Typed wrappers around `/agents` (admin only). */
export function createAgentsApi(client: ApiClient) {
  return {
    list(): Promise<AgentListResponse> {
      return client.json('GET', '/agents', agentListResponseSchema);
    },

    /** The returned token is shown once; callers must not keep it. */
    createToken(input: CreateAgentTokenInput): Promise<CreateAgentTokenResponse> {
      return client.json('POST', '/agents/tokens', createAgentTokenResponseSchema, input);
    },

    async revoke(id: string): Promise<void> {
      await client.json('DELETE', `/agents/${encodeURIComponent(id)}`, agentRevokeResponseSchema, {
        confirm: true,
      });
    },
  };
}

export type AgentsApi = ReturnType<typeof createAgentsApi>;
