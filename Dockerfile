# ════════════════════════════════════════════════
# Umbra-ZK Prover — Multi-stage Dockerfile
# Optimized for high-performance ZK proof generation
# ════════════════════════════════════════════════

# ── Stage 1: Builder ──────────────────────────
FROM golang:1.23-bookworm AS builder

WORKDIR /build

# Cache dependencies first.
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build.
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" \
    -o /build/bin/prover ./cmd/prover

# ── Stage 2: Runtime ─────────────────────────
FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="umbra-zk-prover"
LABEL org.opencontainers.image.version="0.1.0"
LABEL org.opencontainers.image.description="ZK proving service for the Agentic RWA Economy"
LABEL org.opencontainers.image.source="https://github.com/umbra-research/umbra-zk"

# Copy binary from builder.
COPY --from=builder /build/bin/prover /prover

# Pre-computed keys can be mounted at /keys.
VOLUME ["/keys"]

# gRPC port.
EXPOSE 50051

# Run as non-root.
USER nonroot:nonroot

ENTRYPOINT ["/prover"]
CMD ["--serve", "--port", ":50051", "--pk", "/keys/delegation.pk", "--vk", "/keys/delegation.vk"]
