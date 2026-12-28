# syntax=docker/dockerfile:1

# ---- build ----
# Always the newest Go, because parts of it become part of the program.
FROM golang:1-alpine AS build
RUN apk add --no-cache libcap
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/sneechbot ./cmd/sneechbot \
 # Lets the non-root process bind honeypot ports below 1024 (e.g. 23).
 && setcap cap_net_bind_service=+ep /out/sneechbot \
 && mkdir -p /out/state

# ---- export: `docker build --target export --output bin .` drops the binary
# into ./bin without installing Go (for the systemd install). ----
FROM scratch AS export
COPY --from=build /out/sneechbot /sneechbot

# ---- runtime: ~20 MB, no shell, runs as an unprivileged user ----
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sneechbot /usr/local/bin/sneechbot
# Owned by the runtime user so a fresh named volume mounted here is writable.
COPY --from=build --chown=65532:65532 /out/state /var/lib/sneechbot
ENV GOMEMLIMIT=96MiB \
    SNEECHBOT_CONFIG=/etc/sneechbot/config.yml
USER 65532:65532
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/sneechbot", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/sneechbot"]
CMD ["run"]
