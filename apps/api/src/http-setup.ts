import { type NestExpressApplication } from '@nestjs/platform-express';

/**
 * Largest JSON body the API accepts. Express defaults to 100 KiB, which would
 * reject kubeconfigs (secret up to 96 KiB plus JSON escaping) on
 * `POST/PUT /api/credentials`. A per-route limit would need `express` as a
 * direct dependency, so the limit is raised globally to the 128 KiB the
 * executor client sends at most. Every route is authenticated and CSRF
 * protected, and the Go executor enforces its own limits.
 */
export const MAX_JSON_BODY = '128kb';

export function configureHttp(app: NestExpressApplication): void {
  app.useBodyParser('json', { limit: MAX_JSON_BODY });
}
