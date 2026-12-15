# Base images are pinned by the digest of their multi-arch index. Update the
# tag and digest together. The Go image must match the toolchain directive in
# go.mod: GOTOOLCHAIN=local makes a mismatch fail instead of downloading Go.
ARG NODE_IMAGE=node:24.24.0-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
ARG GO_IMAGE=golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# The web UI and the Go binary are built on the build machine's platform and
# cross-compiled for the target one, so a multi-arch build needs no emulation.
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package*.json ./
COPY web/scripts ./scripts
RUN npm ci
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.0.1-dev
ARG COMMIT=unknown
ARG DATE=unknown
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/Miguel7293/PiM/internal/version.Version=${VERSION} -X github.com/Miguel7293/PiM/internal/version.Commit=${COMMIT} -X github.com/Miguel7293/PiM/internal/version.Date=${DATE}" -o /pim ./cmd/pim

RUN mkdir /data

FROM ${RUNTIME_IMAGE}
COPY --from=build /pim /pim
COPY --from=build --chown=65532:65532 /data /data
ENV PIM_DATA_DIR=/data PIM_ADDR=0.0.0.0:8787 PIM_ALLOW_REMOTE=1
VOLUME ["/data"]
EXPOSE 8787
# Publish only on loopback: docker run -p 127.0.0.1:8787:8787 IMAGE
ENTRYPOINT ["/pim", "serve"]
