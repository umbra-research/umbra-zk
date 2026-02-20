package prover

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
)

// Server implements the ProverService gRPC interface.
// It wraps the Engine and WitnessBridge to provide proof generation
// and verification over gRPC.
//
// Note: This is a pure Go implementation. The actual gRPC stubs
// (generated from proto) would call these methods. This avoids a
// hard dependency on protoc-generated code for compilation.
type Server struct {
	engine *Engine
	bridge *WitnessBridge
	logger *slog.Logger
}

// ServerOption is a functional option for configuring the Server.
type ServerOption func(*Server)

// WithServerLogger sets a custom slog logger for the server.
func WithServerLogger(l *slog.Logger) ServerOption {
	return func(s *Server) {
		s.logger = l
	}
}

// NewServer creates a new gRPC-compatible ProverService server.
func NewServer(engine *Engine, opts ...ServerOption) *Server {
	s := &Server{
		engine: engine,
		bridge: NewWitnessBridge(),
		logger: slog.Default(),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// GenerateProofRequest holds the inputs for proof generation.
// This mirrors the Protobuf ProofRequest but uses native Go types.
type GenerateProofRequest struct {
	WitnessInput *WitnessInput
}

// GenerateProofResponse holds the result of proof generation.
// This mirrors the Protobuf ProofResponse.
type GenerateProofResponse struct {
	Proof        []byte
	PublicInputs []byte
	Status       string
	GenerationMs uint64
}

// GenerateProof creates a Groth16 ZK proof for a delegated trade.
//
// Flow:
//  1. WitnessBridge converts raw inputs → gnark DelegationCircuit
//  2. Engine generates the Groth16 proof
//  3. Proof is serialized to bytes for transport
//
// Returns a structured error if any step fails. No panics.
func (s *Server) GenerateProof(ctx context.Context, req *GenerateProofRequest) (*GenerateProofResponse, error) {
	requestStart := time.Now()
	reqLogger := s.logger.With("method", "GenerateProof")

	reqLogger.Info("received proof request")

	// Validate input.
	if req == nil || req.WitnessInput == nil {
		return &GenerateProofResponse{
			Status: "INVALID_ARGUMENT: witness input is nil",
		}, fmt.Errorf("witness input is nil")
	}

	// Build witness from raw inputs.
	witness, err := s.bridge.BuildWitness(req.WitnessInput)
	if err != nil {
		reqLogger.Error("witness construction failed", "error", err)
		return &GenerateProofResponse{
			Status: fmt.Sprintf("INVALID_ARGUMENT: %v", err),
		}, fmt.Errorf("witness construction failed: %w", err)
	}

	// Generate proof.
	result, err := s.engine.Prove(ctx, witness)
	if err != nil {
		reqLogger.Error("proof generation failed", "error", err)
		return &GenerateProofResponse{
			Status: fmt.Sprintf("INTERNAL: %v", err),
		}, fmt.Errorf("proof generation failed: %w", err)
	}

	// Serialize proof to bytes.
	var proofBuf bytes.Buffer
	if _, err := result.Proof.WriteTo(&proofBuf); err != nil {
		reqLogger.Error("proof serialization failed", "error", err)
		return &GenerateProofResponse{
			Status: fmt.Sprintf("INTERNAL: serialization failed: %v", err),
		}, fmt.Errorf("proof serialization failed: %w", err)
	}

	reqLogger.Info("proof generated successfully",
		"generation_ms", result.GenerationMs,
		"total_ms", time.Since(requestStart).Milliseconds(),
		"proof_bytes", proofBuf.Len(),
	)

	return &GenerateProofResponse{
		Proof:        proofBuf.Bytes(),
		Status:       "OK",
		GenerationMs: uint64(result.GenerationMs),
	}, nil
}

// VerifyProofRequest holds the inputs for proof verification.
type VerifyProofRequest struct {
	ProofBytes    []byte
	SanctionsRoot []byte
	GrantHash     []byte
}

// VerifyProofResponse holds the result of proof verification.
type VerifyProofResponse struct {
	Valid   bool
	Message string
}

// VerifyProof checks whether a serialized proof is valid against public inputs.
func (s *Server) VerifyProof(ctx context.Context, req *VerifyProofRequest) (*VerifyProofResponse, error) {
	reqLogger := s.logger.With("method", "VerifyProof")

	reqLogger.Info("received verify request")

	if req == nil || len(req.ProofBytes) == 0 {
		return &VerifyProofResponse{
			Valid:   false,
			Message: "INVALID_ARGUMENT: proof bytes are empty",
		}, fmt.Errorf("proof bytes are empty")
	}

	// Ensure engine is ready (need VK for verification).
	if err := s.engine.EnsureReady(); err != nil {
		return &VerifyProofResponse{
			Valid:   false,
			Message: fmt.Sprintf("INTERNAL: engine not ready: %v", err),
		}, fmt.Errorf("engine not ready: %w", err)
	}

	// Deserialize proof.
	proof := groth16.NewProof(ecc.BN254)
	if _, err := proof.ReadFrom(bytes.NewReader(req.ProofBytes)); err != nil {
		reqLogger.Error("proof deserialization failed", "error", err)
		return &VerifyProofResponse{
			Valid:   false,
			Message: fmt.Sprintf("INVALID_ARGUMENT: invalid proof: %v", err),
		}, fmt.Errorf("proof deserialization failed: %w", err)
	}

	// Build public witness.
	publicWitness := s.bridge.BuildPublicWitness(req.SanctionsRoot, req.GrantHash)

	// Verify.
	if err := s.engine.Verify(ctx, proof, publicWitness); err != nil {
		reqLogger.Info("proof verification failed", "error", err)
		return &VerifyProofResponse{
			Valid:   false,
			Message: fmt.Sprintf("verification failed: %v", err),
		}, nil
	}

	reqLogger.Info("proof verified successfully")
	return &VerifyProofResponse{
		Valid:   true,
		Message: "OK",
	}, nil
}
