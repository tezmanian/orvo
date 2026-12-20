# Orvo API image. Build context: repository root
#   docker build -f apps/api/Dockerfile -t orvo/api:local .
#
# Base images are pinned by digest (ADR 0004, ADR 0014); refresh them with
# scripts/pin-images.sh. A REPLACE_ME placeholder makes the build fail on purpose.

FROM node:22-bookworm-slim@sha256:REPLACE_ME_run_scripts_pin-images_sh AS build
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 CI=true
# pnpm version comes from "packageManager" in package.json. minimumReleaseAge and
# strictDepBuilds in pnpm-workspace.yaml stay in force.
RUN corepack enable
WORKDIR /repo
COPY . .
RUN pnpm install --frozen-lockfile --filter "@orvo/api..."
RUN pnpm --filter @orvo/plugin-sdk build && pnpm --filter @orvo/api build
# Production dependencies only. dist/ and drizzle/ are copied explicitly because
# `pnpm deploy` applies .gitignore rules to the package itself.
RUN pnpm --filter @orvo/api deploy --prod --legacy /out/api \
 && rm -rf /out/api/dist /out/api/drizzle \
 && cp -r apps/api/dist /out/api/dist \
 && cp -r apps/api/drizzle /out/api/drizzle \
 && mkdir -m 0700 /out/data \
 && mkdir -p /out/plugins

FROM node:22-bookworm-slim@sha256:REPLACE_ME_run_scripts_pin-images_sh
ENV NODE_ENV=production \
    ORVO_API_HOST=0.0.0.0 \
    ORVO_API_PORT=4000 \
    ORVO_DATA_DIR=/data \
    ORVO_PLUGINS_DIR=/app/plugins
WORKDIR /app
COPY --from=build /out/api/ ./
COPY --from=build /out/plugins/ ./plugins/
# Owned by the runtime user so a fresh named volume inherits the owner.
COPY --from=build --chown=10001:10001 /out/data /data

# SQLite database (ADR 0005); no secrets are baked into the image.
VOLUME ["/data"]
EXPOSE 4000
USER 10001:10001
CMD ["node", "dist/main.js"]
