import { createAuthApi } from './auth';
import { ApiClient } from './client';
import { createCredentialsApi } from './credentials';

export { ApiClient, CSRF_HEADER } from './client';
export { createAuthApi } from './auth';
export { createCredentialsApi, type CredentialsApi } from './credentials';
export * from './errors';
export * from './schemas';

/** Shared browser-side API (one in-memory CSRF token per page load). */
const client = new ApiClient();
export const api = createAuthApi(client);
export const credentialsApi = createCredentialsApi(client);
