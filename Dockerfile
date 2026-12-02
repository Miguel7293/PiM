FROM node:22.14.0-alpine AS web
WORKDIR /src/web
COPY web/package*.json ./
COPY web/scripts ./scripts
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.25.0-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=0.0.1-dev
ARG COMMIT=unknown
ARG DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/Miguel7293/PiM/internal/version.Version=${VERSION} -X github.com/Miguel7293/PiM/internal/version.Commit=${COMMIT} -X github.com/Miguel7293/PiM/internal/version.Date=${DATE}" -o /pim ./cmd/pim

RUN mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /pim /pim
COPY --from=build --chown=65532:65532 /data /data
ENV PIM_DATA_DIR=/data PIM_ADDR=0.0.0.0:8787 PIM_ALLOW_REMOTE=1
VOLUME ["/data"]
EXPOSE 8787
# Publish only on loopback: docker run -p 127.0.0.1:8787:8787 IMAGE
ENTRYPOINT ["/pim", "serve"]
