# syntax=docker/dockerfile:1

# ---- build ------------------------------------------------------------------
# pg_query_go compiles the PostgreSQL parser (C) via cgo, so the build stage
# needs a C toolchain and the runtime needs glibc.
FROM golang:1.25-bookworm AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 go build -trimpath \
      -ldflags "-s -w -X github.com/migration-guard/migration-guard/internal/cli.Version=${VERSION}" \
      -o /out/migration-guard ./cmd/migration-guard

# ---- runtime ----------------------------------------------------------------
FROM gcr.io/distroless/base-debian12:nonroot
COPY --from=build /out/migration-guard /usr/local/bin/migration-guard
COPY examples /examples
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/migration-guard"]
CMD ["serve", "--port", "8080"]
