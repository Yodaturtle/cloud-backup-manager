#!/bin/sh
# Builds the remote helper binaries for all supported architectures into
# internal/helperbin/bin, where they are embedded into the central binary.
set -eu
cd "$(dirname "$0")/.."
out=internal/helperbin/bin
mkdir -p "$out"
for arch in amd64 arm64; do
  for cmd in backup-runner backup-admin; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" \
      -o "$out/$cmd-linux-$arch" "./cmd/$cmd"
  done
done
ls -l "$out"
