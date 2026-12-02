#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
VERSION=$(git describe --tags --always --dirty)
COMMIT=$(git rev-parse HEAD)
SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)
export SOURCE_DATE_EPOCH CGO_ENABLED=0
DATE=$(git show -s --format=%cI HEAD)
(cd web && npm ci && npm run build)
mkdir -p dist
for target in windows/amd64 linux/amd64 linux/arm64 darwin/arm64; do
  GOOS=${target%/*}; GOARCH=${target#*/}; export GOOS GOARCH
  name="pim-$GOOS-$GOARCH"
  [ "$GOOS" != windows ] || name="$name.exe"
  go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/Miguel7293/PiM/internal/version.Version=$VERSION -X github.com/Miguel7293/PiM/internal/version.Commit=$COMMIT -X github.com/Miguel7293/PiM/internal/version.Date=$DATE" -o "dist/$name" ./cmd/pim
done
(cd dist && if command -v sha256sum >/dev/null 2>&1; then sha256sum pim-windows-amd64.exe pim-linux-amd64 pim-linux-arm64 pim-darwin-arm64; else shasum -a 256 pim-windows-amd64.exe pim-linux-amd64 pim-linux-arm64 pim-darwin-arm64; fi > SHA256SUMS)
