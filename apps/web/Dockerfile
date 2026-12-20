# Orvo web image. Build context: repository root
#   docker build -f apps/web/Dockerfile -t orvo/web:local .
#
# Base images are pinned by digest (ADR 0004, ADR 0014); refresh them with
# scripts/pin-images.sh. A REPLACE_ME placeholder makes the build fail on purpose.

FROM node:22-bookworm-slim@sha256:REPLACE_ME_run_scripts_pin-images_sh AS build
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 CI=true NEXT_TELEMETRY_DISABLED=1
RUN corepack enable
WORKDIR /repo
COPY . .
RUN pnpm install --frozen-lockfile --filter "@orvo/web..."
# ORVO_API_URL is deliberately not needed here: the /api proxy reads it at runtime.
RUN pnpm --filter @orvo/web build

FROM node:22-bookworm-slim@sha256:REPLACE_ME_run_scripts_pin-images_sh
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000
WORKDIR /app
COPY --from=build /repo/apps/web/.next/standalone ./
COPY --from=build /repo/apps/web/.next/static ./apps/web/.next/static
# Next.js writes its runtime cache here; compose mounts a tmpfs on it so the root
# file system can stay read-only.
RUN mkdir -p /app/apps/web/.next/cache && chown 10001:10001 /app/apps/web/.next/cache

EXPOSE 3000
USER 10001:10001
CMD ["node", "apps/web/server.js"]
