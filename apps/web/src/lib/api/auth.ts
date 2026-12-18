import { ApiClient } from './client';
import {
  meResponseSchema,
  setupResponseSchema,
  totpEnrollResponseSchema,
  type LoginInput,
  type MeResponse,
  type SetupInput,
  type SetupResponse,
  type TotpEnrollResponse,
} from './schemas';

/** Typed wrappers around the `/auth/*` endpoints of the API. */
export function createAuthApi(client: ApiClient) {
  return {
    setup(input: SetupInput): Promise<SetupResponse> {
      return client.json('POST', '/auth/setup', setupResponseSchema, input);
    },

    async login(input: LoginInput): Promise<MeResponse> {
      const me = await client.json('POST', '/auth/login', meResponseSchema, input);
      client.setCsrfToken(me.csrfToken);
      return me;
    },

    async logout(): Promise<void> {
      try {
        await client.empty('POST', '/auth/logout');
      } finally {
        client.setCsrfToken(null);
      }
    },

    me(): Promise<MeResponse> {
      return client.loadMe();
    },

    enrollTotp(): Promise<TotpEnrollResponse> {
      return client.json('POST', '/auth/totp/enroll', totpEnrollResponseSchema);
    },

    verifyTotp(code: string): Promise<void> {
      return client.empty('POST', '/auth/totp/verify', { code });
    },
  };
}

export type AuthApi = ReturnType<typeof createAuthApi>;
