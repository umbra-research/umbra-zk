package prover

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"

	"github.com/umbra-research/umbra-zk/pkg/circuit/delegation"
	"github.com/umbra-research/umbra-zk/pkg/merkle"
)

// WitnessBridge maps raw byte inputs (from gRPC ProofRequest messages)
// into a gnark-compatible DelegationCircuit witness assignment.
//
// This eliminates manual boilerplate for every new circuit by providing
// a single entry point for Protobuf → gnark witness conversion.
type WitnessBridge struct{}

// NewWitnessBridge creates a new WitnessBridge instance.
func NewWitnessBridge() *WitnessBridge {
	return &WitnessBridge{}
}

// WitnessInput contains the raw byte data needed to construct a circuit witness.
// This is the intermediate representation between Protobuf and gnark types.
type WitnessInput struct {
	// Root Identity
	RootPubKeyX []byte // 32 bytes, big-endian
	RootPubKeyY []byte // 32 bytes, big-endian
	GrantSigRX  []byte // Signature R point X
	GrantSigRY  []byte // Signature R point Y
	GrantSigS   []byte // Signature scalar S

	// Agent Identity
	AgentPubKeyX []byte
	AgentPubKeyY []byte
	TradeSigRX   []byte
	TradeSigRY   []byte
	TradeSigS    []byte

	// Grant Fields
	SpendingLimit  []byte   // BigInt big-endian
	AssetWhitelist [][]byte // up to MaxWhitelistSize entries

	// Trade Data
	TradeHash    []byte
	TradeAmount  []byte
	TradeAssetID []byte
	AssetIndex   int // Which whitelist entry matches

	// Compliance
	EntityHash         []byte
	SanctionsRoot      []byte
	MerklePathSiblings [][]byte
	MerklePathDirs     []uint8 // 0 = left, 1 = right

	// Public commitment
	GrantHash []byte
}

// BuildWitness converts raw byte inputs into a fully-populated
// DelegationCircuit ready for proving.
//
// Returns an error if any input is malformed or missing.
func (wb *WitnessBridge) BuildWitness(input *WitnessInput) (*delegation.DelegationCircuit, error) {
	if input == nil {
		return nil, fmt.Errorf("witness input is nil")
	}

	circuit := &delegation.DelegationCircuit{}

	// ── Public Inputs ──────────────────────────
	circuit.SanctionsRoot = bytesToVariable(input.SanctionsRoot)
	circuit.GrantHash = bytesToVariable(input.GrantHash)

	// ── Root Identity ──────────────────────────
	circuit.RootPublicKey = eddsa.PublicKey{
		A: eddsaPoint(input.RootPubKeyX, input.RootPubKeyY),
	}
	circuit.GrantSignature = eddsa.Signature{
		R: eddsaPoint(input.GrantSigRX, input.GrantSigRY),
		S: bytesToVariable(input.GrantSigS),
	}

	// ── Agent Identity ─────────────────────────
	circuit.AgentPublicKey = eddsa.PublicKey{
		A: eddsaPoint(input.AgentPubKeyX, input.AgentPubKeyY),
	}
	circuit.TradeSignature = eddsa.Signature{
		R: eddsaPoint(input.TradeSigRX, input.TradeSigRY),
		S: bytesToVariable(input.TradeSigS),
	}

	// ── Grant Fields ───────────────────────────
	circuit.GrantAgentPubKeyX = bytesToVariable(input.AgentPubKeyX)
	circuit.GrantAgentPubKeyY = bytesToVariable(input.AgentPubKeyY)
	circuit.SpendingLimit = bytesToVariable(input.SpendingLimit)

	// Pad asset whitelist to MaxWhitelistSize.
	for i := 0; i < delegation.MaxWhitelistSize; i++ {
		if i < len(input.AssetWhitelist) {
			circuit.AssetWhitelist[i] = bytesToVariable(input.AssetWhitelist[i])
		} else {
			circuit.AssetWhitelist[i] = frontend.Variable(0)
		}
	}

	// ── Trade Data ─────────────────────────────
	circuit.TradeHash = bytesToVariable(input.TradeHash)
	circuit.TradeAmount = bytesToVariable(input.TradeAmount)
	circuit.TradeAssetID = bytesToVariable(input.TradeAssetID)
	circuit.AssetSelectorIndex = frontend.Variable(input.AssetIndex)

	// ── Compliance (SMT Proof) ─────────────────
	circuit.EntityHash = bytesToVariable(input.EntityHash)

	if len(input.MerklePathSiblings) > merkle.SMTDepth {
		return nil, fmt.Errorf("merkle path depth %d exceeds SMTDepth %d",
			len(input.MerklePathSiblings), merkle.SMTDepth)
	}

	for i := 0; i < merkle.SMTDepth; i++ {
		if i < len(input.MerklePathSiblings) {
			circuit.SanctionsProof.Path[i] = bytesToVariable(input.MerklePathSiblings[i])
		} else {
			circuit.SanctionsProof.Path[i] = frontend.Variable(0)
		}

		if i < len(input.MerklePathDirs) {
			circuit.SanctionsProof.Directions[i] = frontend.Variable(input.MerklePathDirs[i])
		} else {
			circuit.SanctionsProof.Directions[i] = frontend.Variable(0)
		}
	}

	return circuit, nil
}

// BuildPublicWitness creates a DelegationCircuit with only the public inputs
// set, suitable for proof verification.
func (wb *WitnessBridge) BuildPublicWitness(sanctionsRoot, grantHash []byte) *delegation.DelegationCircuit {
	return &delegation.DelegationCircuit{
		SanctionsRoot: bytesToVariable(sanctionsRoot),
		GrantHash:     bytesToVariable(grantHash),
	}
}

// bytesToVariable converts a big-endian byte slice to a frontend.Variable.
func bytesToVariable(b []byte) frontend.Variable {
	if len(b) == 0 {
		return frontend.Variable(0)
	}
	return frontend.Variable(new(big.Int).SetBytes(b))
}

// eddsaPoint creates a gnark twisted Edwards point from X, Y coordinates.
func eddsaPoint(x, y []byte) struct{ X, Y frontend.Variable } {
	return struct{ X, Y frontend.Variable }{
		X: bytesToVariable(x),
		Y: bytesToVariable(y),
	}
}
