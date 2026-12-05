# syntax=docker/dockerfile:1

# ---- build -----------------------------------------------------------------
FROM golang:1.27-alpine AS build

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w \
        -X github.com/123panNextGen/123png-server/internal/version.Version=${VERSION} \
        -X github.com/123panNextGen/123png-server/internal/version.Commit=${COMMIT} \
        -X github.com/123panNextGen/123png-server/internal/version.BuildTime=${BUILD_TIME}" \
      -o /out/123png-server ./cmd/123png-server && \
    CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w \
        -X github.com/123panNextGen/123png-server/internal/version.Version=${VERSION} \
        -X github.com/123panNextGen/123png-server/internal/version.Commit=${COMMIT} \
        -X github.com/123panNextGen/123png-server/internal/version.BuildTime=${BUILD_TIME}" \
      -o /out/admin ./cmd/admin

# ---- runtime ---------------------------------------------------------------
FROM alpine:3.24

RUN apk add --no-cache ca-certificates tzdata su-exec && \
    addgroup -g 10001 -S app && \
    adduser -u 10001 -S -G app -h /app app && \
    mkdir -p /data/blobs && chown -R app:app /data

COPY --from=build /out/123png-server /usr/local/bin/123png-server
COPY --from=build /out/admin /usr/local/bin/admin
COPY scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

ENV STORAGE_DIR=/data/blobs \
    HTTP_ADDR=:8080

EXPOSE 8080
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["123png-server"]
