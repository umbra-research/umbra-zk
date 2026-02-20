// Package compliance provides composable ZK circuit gadgets for regulatory
// compliance checks. These gadgets compose lower-level primitives from
// pkg/identity and pkg/merkle into high-level assertions that can be
// embedded in any gnark circuit.
//
// Design Philosophy: "Infrastructure-as-Code" — compliance rules are
// expressed as circuit constraints, making illegal trades mathematically
// impossible to prove (Ex-ante Compliance).
package compliance

import (
	"github.com/consensys/gnark/frontend"

	"github.com/umbra-research/umbra-zk/pkg/merkle"
)

// AssertNotSanctioned verifies inside the ZK circuit that the given entity
// is NOT present in the sanctions list (Sparse Merkle Tree).
//
// If the entity IS sanctioned, the circuit will be unsatisfiable and no
// proof can be generated — ensuring ex-ante compliance.
//
// Parameters:
//   - api:            the gnark constraint system API.
//   - entityHash:     hash of the entity (Root Identity) to check.
//   - proof:          SMT non-membership proof (sibling path + directions).
//   - sanctionsRoot:  the public Merkle root of the current sanctions list.
func AssertNotSanctioned(
	api frontend.API,
	entityHash frontend.Variable,
	proof merkle.SMTProof,
	sanctionsRoot frontend.Variable,
) {
	merkle.VerifyNonMembership(api, proof, sanctionsRoot, entityHash)
}

// AssertWithinSpendingLimit verifies that the trade amount does not exceed
// the spending limit defined in the Delegation Grant.
//
// Parameters:
//   - api:           the gnark constraint system API.
//   - tradeAmount:   the amount the agent is trying to trade.
//   - spendingLimit: the maximum cumulative spending allowed by the grant.
func AssertWithinSpendingLimit(
	api frontend.API,
	tradeAmount frontend.Variable,
	spendingLimit frontend.Variable,
) {
	api.AssertIsLessOrEqual(tradeAmount, spendingLimit)
}

// AssertAssetAllowed verifies that the traded asset is in the grant's
// whitelist using a 1-of-N selector pattern.
//
// The circuit checks that at least one entry in the whitelist matches
// the asset being traded. If no match exists, the circuit is unsatisfiable.
//
// Parameters:
//   - api:            the gnark constraint system API.
//   - assetID:        the asset the agent is trying to trade.
//   - whitelist:      the list of allowed assets from the Delegation Grant.
//   - selectorIndex:  which whitelist entry the agent claims matches (hint).
func AssertAssetAllowed(
	api frontend.API,
	assetID frontend.Variable,
	whitelist []frontend.Variable,
	selectorIndex frontend.Variable,
) {
	// Use the selector index to pick the claimed matching asset.
	// The agent must provide the correct index as a private witness.
	selectedAsset := whitelist[0]
	for i := 1; i < len(whitelist); i++ {
		isSelected := api.IsZero(api.Sub(selectorIndex, i))
		selectedAsset = api.Select(isSelected, whitelist[i], selectedAsset)
	}
	api.AssertIsEqual(assetID, selectedAsset)
}
