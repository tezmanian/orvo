import { ApiClient } from './client';
import {
  credentialDeleteResponseSchema,
  credentialListResponseSchema,
  credentialMetadataSchema,
  type CreateCredentialInput,
  type CredentialMetadata,
  type ReplaceCredentialInput,
} from './schemas';

/** Typed wrappers around `/credentials` (admin only, write-only: no secret ever comes back). */
export function createCredentialsApi(client: ApiClient) {
  return {
    async list(): Promise<CredentialMetadata[]> {
      const { entries } = await client.json('GET', '/credentials', credentialListResponseSchema);
      return entries;
    },

    create(input: CreateCredentialInput): Promise<CredentialMetadata> {
      return client.json('POST', '/credentials', credentialMetadataSchema, input);
    },

    replace(id: string, input: ReplaceCredentialInput): Promise<CredentialMetadata> {
      return client.json(
        'PUT',
        `/credentials/${encodeURIComponent(id)}`,
        credentialMetadataSchema,
        input,
      );
    },

    async remove(id: string): Promise<void> {
      await client.json(
        'DELETE',
        `/credentials/${encodeURIComponent(id)}`,
        credentialDeleteResponseSchema,
        { confirm: true },
      );
    },
  };
}

export type CredentialsApi = ReturnType<typeof createCredentialsApi>;
