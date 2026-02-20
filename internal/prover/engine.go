// Package prover provides the ZK proving engine for Umbra-ZK v0.1.0.
//
// It manages the lifecycle of compiled constraint systems, proving keys,
// and verification keys. Uses sync.Once for lazy initialization and
// structured slog logging throughout.
package prover

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/umbra-research/umbra-zk/pkg/circuit/delegation"
)

// Engine is the core ZK proving engine. It holds the compiled constraint
// system, proving key, and verification key for Groth16 proofs on BN254.
//
// The engine uses sync.Once to lazily compile the circuit and run trusted
// setup on the first call to Prove(). This avoids blocking server startup.
type Engine struct {
	ccs constraint.ConstraintSystem
	pk  groth16.ProvingKey
	vk  groth16.VerifyingKey

	initOnce sync.Once
	initErr  error

	// Configuration
	numWorkers int
	useGPU     bool
	pkPath     string
	vkPath     string
	logger     *slog.Logger
}

// Option is a functional option for configuring the Engine.
type Option func(*Engine)

// WithNumWorkers sets the number of parallel workers for MSM computation.
func WithNumWorkers(n int) Option {
	return func(e *Engine) {
		e.numWorkers = n
	}
}

// WithGPU enables ICICLE GPU acceleration for proof generation.
func WithGPU(enabled bool) Option {
	return func(e *Engine) {
		e.useGPU = enabled
	}
}

// WithLogger sets a custom slog logger for the engine.
func WithLogger(l *slog.Logger) Option {
	return func(e *Engine) {
		e.logger = l
	}
}

// WithKeyPaths sets the file paths for loading/saving proving and
// verification keys. If these files exist, keys are loaded from disk
// instead of running a fresh trusted setup.
func WithKeyPaths(pkPath, vkPath string) Option {
	return func(e *Engine) {
		e.pkPath = pkPath
		e.vkPath = vkPath
	}
}

// New creates a new Engine with the given options.
// The engine does NOT compile the circuit or run setup at creation time.
// Use EnsureReady() or call Prove() to trigger lazy initialization.
func New(opts ...Option) *Engine {
	e := &Engine{
		numWorkers: 4,
		useGPU:     false,
		logger:     slog.Default(),
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// EnsureReady forces the engine to compile the circuit and load/generate
// keys. This is useful for pre-warming during server startup.
func (e *Engine) EnsureReady() error {
	e.initOnce.Do(func() {
		e.initErr = e.initialize()
	})
	return e.initErr
}

// initialize compiles the circuit and either loads keys from disk or runs
// a fresh Groth16 trusted setup.
func (e *Engine) initialize() error {
	e.logger.Info("compiling delegation circuit to R1CS")
	start := time.Now()

	var circuit delegation.DelegationCircuit
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)
	if err != nil {
		return fmt.Errorf("circuit compilation failed: %w", err)
	}
	e.ccs = ccs

	e.logger.Info("circuit compiled",
		"constraints", ccs.GetNbConstraints(),
		"public_vars", ccs.GetNbPublicVariables(),
		"secret_vars", ccs.GetNbSecretVariables(),
		"duration_ms", time.Since(start).Milliseconds(),
	)

	// Try loading pre-computed keys from disk.
	if e.pkPath != "" && e.vkPath != "" {
		if err := e.loadKeys(); err == nil {
			e.logger.Info("loaded proving/verification keys from disk",
				"pk_path", e.pkPath,
				"vk_path", e.vkPath,
			)
			return nil
		}
		e.logger.Warn("failed to load keys from disk, running fresh setup",
			"pk_path", e.pkPath,
			"vk_path", e.vkPath,
		)
	}

	// Run Groth16 trusted setup.
	e.logger.Info("running Groth16 trusted setup")
	setupStart := time.Now()

	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return fmt.Errorf("groth16 setup failed: %w", err)
	}
	e.pk = pk
	e.vk = vk

	e.logger.Info("trusted setup complete",
		"duration_ms", time.Since(setupStart).Milliseconds(),
	)

	// Persist keys if paths are configured.
	if e.pkPath != "" && e.vkPath != "" {
		if err := e.SaveKeys(e.pkPath, e.vkPath); err != nil {
			e.logger.Warn("failed to persist keys", "error", err)
		}
	}

	return nil
}

// loadKeys loads pre-computed proving and verification keys from disk.
func (e *Engine) loadKeys() error {
	pk := groth16.NewProvingKey(ecc.BN254)
	pkFile, err := os.Open(e.pkPath)
	if err != nil {
		return fmt.Errorf("opening proving key: %w", err)
	}
	defer pkFile.Close()
	if _, err := pk.ReadFrom(pkFile); err != nil {
		return fmt.Errorf("reading proving key: %w", err)
	}

	vk := groth16.NewVerifyingKey(ecc.BN254)
	vkFile, err := os.Open(e.vkPath)
	if err != nil {
		return fmt.Errorf("opening verification key: %w", err)
	}
	defer vkFile.Close()
	if _, err := vk.ReadFrom(vkFile); err != nil {
		return fmt.Errorf("reading verification key: %w", err)
	}

	e.pk = pk
	e.vk = vk
	return nil
}

// ProveResult contains the output of a proof generation call.
type ProveResult struct {
	Proof        groth16.Proof
	GenerationMs int64
}

// Prove generates a Groth16 proof from a full witness (public + secret).
// The context is checked for cancellation before and after proof generation.
func (e *Engine) Prove(ctx context.Context, fullWitness *delegation.DelegationCircuit) (*ProveResult, error) {
	if err := e.EnsureReady(); err != nil {
		return nil, fmt.Errorf("engine not ready: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context cancelled before proving: %w", err)
	}

	witness, err := frontend.NewWitness(fullWitness, ecc.BN254.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("witness creation failed: %w", err)
	}

	start := time.Now()
	proof, err := groth16.Prove(e.ccs, e.pk, witness)
	elapsed := time.Since(start)

	if err != nil {
		return nil, fmt.Errorf("proof generation failed: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context cancelled after proving: %w", err)
	}

	e.logger.Info("proof generated",
		"duration_ms", elapsed.Milliseconds(),
	)

	return &ProveResult{
		Proof:        proof,
		GenerationMs: elapsed.Milliseconds(),
	}, nil
}

// Verify checks a Groth16 proof against the public witness.
func (e *Engine) Verify(ctx context.Context, proof groth16.Proof, publicWitness *delegation.DelegationCircuit) error {
	if err := e.EnsureReady(); err != nil {
		return fmt.Errorf("engine not ready: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("context cancelled: %w", err)
	}

	witness, err := frontend.NewWitness(publicWitness, ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return fmt.Errorf("public witness creation failed: %w", err)
	}

	return groth16.Verify(proof, e.vk, witness)
}

// SaveKeys persists the proving key and verification key to files.
func (e *Engine) SaveKeys(pkPath, vkPath string) error {
	if err := writeToFile(pkPath, e.pk); err != nil {
		return fmt.Errorf("saving proving key: %w", err)
	}
	if err := writeToFile(vkPath, e.vk); err != nil {
		return fmt.Errorf("saving verification key: %w", err)
	}
	return nil
}

// GetConstraintCount returns the number of R1CS constraints in the circuit.
// Returns 0 if the engine has not been initialized yet.
func (e *Engine) GetConstraintCount() int {
	if e.ccs == nil {
		return 0
	}
	return e.ccs.GetNbConstraints()
}

// GetVerifyingKey returns the Groth16 verification key.
// Returns nil if the engine has not been initialized.
func (e *Engine) GetVerifyingKey() groth16.VerifyingKey {
	return e.vk
}

// writeToFile writes a gnark serializable object to a file.
func writeToFile(path string, obj io.WriterTo) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = obj.WriteTo(f)
	return err
}
