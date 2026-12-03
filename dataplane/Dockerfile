# syntax=docker/dockerfile:1

FROM golang:1.27.2-bookworm AS builder
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        clang llvm gcc libbpf-dev libelf-dev linux-libc-dev pkg-config && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go generate ./cmd/shield
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/shield ./cmd/shield

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/shield /usr/local/bin/shield
USER 0
ENTRYPOINT ["/usr/local/bin/shield"]
