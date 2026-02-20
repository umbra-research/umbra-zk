.PHONY: all build test bench clean proto-gen circuit-setup lint

# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────
GO          := go
GOFLAGS     := -trimpath
MODULE      := github.com/umbra-research/umbra-zk
PROTO_DIR   := proto
GEN_DIR     := gen/go

# ──────────────────────────────────────────────
# Default
# ──────────────────────────────────────────────
all: build test

# ──────────────────────────────────────────────
# Build
# ──────────────────────────────────────────────
build:
	@echo ">>> Building all packages..."
	$(GO) build $(GOFLAGS) ./...

# ──────────────────────────────────────────────
# Test
# ──────────────────────────────────────────────
test:
	@echo ">>> Running tests..."
	$(GO) test -v -count=1 -race ./...

test-circuit:
	@echo ">>> Running circuit tests..."
	$(GO) test -v -count=1 ./pkg/circuit/delegation/...

# ──────────────────────────────────────────────
# Benchmarks
# ──────────────────────────────────────────────
bench:
	@echo ">>> Running benchmarks..."
	$(GO) test -bench=. -benchmem -run=^$$ ./pkg/circuit/delegation/...

# ──────────────────────────────────────────────
# Protobuf Generation
# ──────────────────────────────────────────────
proto-gen:
	@echo ">>> Generating Protobuf Go code..."
	@mkdir -p $(GEN_DIR)
	protoc \
		--proto_path=$(PROTO_DIR) \
		--go_out=$(GEN_DIR) --go_opt=paths=source_relative \
		--go-grpc_out=$(GEN_DIR) --go-grpc_opt=paths=source_relative \
		$(PROTO_DIR)/umbra/v1/delegation.proto

# ──────────────────────────────────────────────
# Circuit Setup (Groth16 Trusted Setup)
# ──────────────────────────────────────────────
circuit-setup:
	@echo ">>> Running Groth16 trusted setup for DelegationCircuit..."
	$(GO) run ./cmd/prover/ --setup

# ──────────────────────────────────────────────
# Lint
# ──────────────────────────────────────────────
lint:
	@echo ">>> Running linter..."
	golangci-lint run ./...

# ──────────────────────────────────────────────
# Clean
# ──────────────────────────────────────────────
clean:
	@echo ">>> Cleaning build artifacts..."
	$(GO) clean -cache -testcache
	rm -rf $(GEN_DIR)
	rm -f delegation.pk delegation.vk delegation.ccs
