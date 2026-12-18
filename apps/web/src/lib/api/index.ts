import { createAuthApi } from './auth';
import { ApiClient } from './client';

export { ApiClient, CSRF_HEADER } from './client';
export { createAuthApi } from './auth';
export * from './errors';
export * from './schemas';

/** Shared browser-side API (one in-memory CSRF token per page load). */
export const api = createAuthApi(new ApiClient());
