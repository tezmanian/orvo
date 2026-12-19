# Orvo executor image. Build context: repository root
#   docker build -f services/executor/Dockerfile -t orvo/executor:local .
#
# Base images are pinned by digest (ADR 0004, ADR 0014). Resolve or refresh the
# digests with scripts/pin-images.sh. A REPLACE_ME placeholder makes the build fail
# on purpose.

FROM golang:1.24-bookworm@sha256:REPLACE_ME_run_scripts_pin-images_sh AS build
WORKDIR /src
# Standard library only: no module download step.
COPY services/executor/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/executor ./cmd/executor \
 && mkdir -m 0700 -p /out/data/executor \
 && mkdir -m 0700 -p /out/export

FROM gcr.io/distroless/static-debian12:nonroot@sha256:REPLACE_ME_run_scripts_pin-images_sh
COPY --from=build /out/executor /usr/local/bin/executor
# Empty, owned by the runtime user so a fresh named volume inherits the owner.
COPY --from=build --chown=10001:10001 /out/data/executor /data/executor
COPY --from=build --chown=10001:10001 /out/export /export

# Inside the container the listener must be reachable from the Compose network;
# the host binding is decided in deploy/compose.yml (the port is never published).
ENV ORVO_EXECUTOR_DATA_DIR=/data/executor \
    ORVO_EXECUTOR_ADDR=0.0.0.0:4100

# PKI, credential key and encrypted credentials live here, never in the image.
VOLUME ["/data/executor"]
EXPOSE 4100
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/executor"]
CMD ["serve"]
