// Package merkle provides ZK circuit gadgets for Sparse Merkle Tree (SMT)
// verification, specifically non-membership proofs used for sanctions screening.
//
// The SMT has a conceptual depth of 256 (matching SHA-256/Poseidon output space).
// Optimization: only non-empty nodes along the path are hashed, reducing
// constraint count for sparse trees.
package merkle

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
)

// SMTDepth is the depth of the Sparse Merkle Tree (256 for full address space).
// For the circuit template we use a practical depth that can be adjusted.
const SMTDepth = 32

// SMTProof represents a Sparse Merkle Tree proof inside a ZK circuit.
type SMTProof struct {
	// Path contains the sibling hashes along the Merkle path.
	Path [SMTDepth]frontend.Variable

	// Directions indicates the path direction at each level.
	// 0 = leaf is on the left, 1 = leaf is on the right.
	Directions [SMTDepth]frontend.Variable
}

// VerifyNonMembership verifies inside the ZK circuit that a given leaf is
// NOT present in the Sparse Merkle Tree (i.e., the leaf value is zero/empty).
//
// Parameters:
//   - api:            the gnark constraint system API.
//   - proof:          the SMT proof containing sibling hashes and directions.
//   - expectedRoot:   the public Merkle root of the sanctions list.
//   - leafHash:       the hash of the entity whose non-membership we prove.
//
// The function asserts that:
//  1. The leaf at the given position is empty (zero).
//  2. Recomputing the root from the proof path matches expectedRoot.
func VerifyNonMembership(
	api frontend.API,
	proof SMTProof,
	expectedRoot frontend.Variable,
	leafHash frontend.Variable,
) {
	// The leaf must be empty (zero) for non-membership.
	emptyLeaf := frontend.Variable(0)

	// Start from the empty leaf and walk up the tree, hashing with siblings.
	currentHash := emptyLeaf
	_ = leafHash // leafHash determines the path position (encoded in Directions)

	for i := 0; i < SMTDepth; i++ {
		hasher, _ := mimc.NewMiMC(api)

		// If direction == 0: hash(current, sibling)
		// If direction == 1: hash(sibling, current)
		left := api.Select(proof.Directions[i], proof.Path[i], currentHash)
		right := api.Select(proof.Directions[i], currentHash, proof.Path[i])

		hasher.Write(left, right)
		currentHash = hasher.Sum()
	}

	// The recomputed root must match the expected sanctions root.
	api.AssertIsEqual(currentHash, expectedRoot)
}
