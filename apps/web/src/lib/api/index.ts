import { createAuthApi } from './auth';
import { ApiClient } from './client';
import { createAgentsApi } from './agents';
import { createCredentialsApi } from './credentials';
import { createDockerApi } from './docker';

export { ApiClient, CSRF_HEADER } from './client';
export { createAuthApi } from './auth';
export { createAgentsApi, type AgentsApi } from './agents';
export { createCredentialsApi, type CredentialsApi } from './credentials';
export { createDockerApi, InvalidDockerTargetError, type DockerApi } from './docker';
export * from './errors';
export * from './schemas';

/** Shared browser-side API (one in-memory CSRF token per page load). */
const client = new ApiClient();
export const api = createAuthApi(client);
export const credentialsApi = createCredentialsApi(client);
export const agentsApi = createAgentsApi(client);
export const dockerApi = createDockerApi(client);
