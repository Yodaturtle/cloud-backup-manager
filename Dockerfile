# Cloud Backup Manager – multi-stage build.
# Stage 1 builds the web UI, stage 2 compiles a static Go binary with the UI
# embedded, stage 3 is a minimal non-root runtime image.

FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY scripts ./scripts
COPY --from=web /src/web/dist ./internal/webui/dist
# Remote helpers for all supported server architectures are embedded into
# the central binary and uploaded to the servers during setup.
RUN sh scripts/build-helpers.sh \
 && go build -ldflags="-s -w" -o /out/cbm-server ./cmd/cbm-server
# License texts, if present in the source tree.
COPY go.mod LICENS[E] THIRD_PARTY_LICENSE[S] /out/licenses/
RUN rm /out/licenses/go.mod

FROM alpine:3.22
# Mount points exist in the image with the application owner, so newly
# created named volumes inherit the correct ownership.
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S -g 10001 cbm \
 && adduser -S -D -H -u 10001 -G cbm cbm \
 && mkdir -p /data/repository /data/logs \
 && chown -R 10001:10001 /data \
 && chmod -R 0700 /data
COPY --from=build /out/cbm-server /usr/local/bin/cbm-server
COPY --from=build /out/licenses/ /usr/share/licenses/cloud-backup-manager/
USER 10001:10001
ENV APP_DATA_DIR=/data \
    APP_LISTEN_ADDR=:8080 \
    APP_MASTER_KEY_FILE=/run/secrets/app_master_key
EXPOSE 8080
# The health check calls /health, which checks the process and the database.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["/usr/local/bin/cbm-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/cbm-server"]
