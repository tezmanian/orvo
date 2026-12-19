import { createAuthApi } from './auth';
import { ApiClient } from './client';
import { createCredentialsApi } from './credentials';
import { createDockerApi } from './docker';

export { ApiClient, CSRF_HEADER } from './client';
export { createAuthApi } from './auth';
export { createCredentialsApi, type CredentialsApi } from './credentials';
export { createDockerApi, InvalidDockerTargetError, type DockerApi } from './docker';
export * from './errors';
export * from './schemas';

/** Shared browser-side API (one in-memory CSRF token per page load). */
const client = new ApiClient();
export const api = createAuthApi(client);
export const credentialsApi = createCredentialsApi(client);
export const dockerApi = createDockerApi(client);
