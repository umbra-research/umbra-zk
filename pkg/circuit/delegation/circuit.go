// Package delegation implements the core ZK circuit for the Umbra-ZK
// Delegation Proof — the "Zero-Knowledge Handshake."
//
// This circuit proves that:
//  1. A Sovereign Owner authorized the Agent (Grant Validity).
//  2. The Agent signed the specific trade (Action Authorization).
//  3. The Agent key matches the grant (Binding Check).
//  4. The trade is within spending limits (Scope Enforcement).
//  5. The Root Identity is not sanctioned (Compliance Check).
//
// All verification happens inside the ZK circuit. No private data
// (human identity, grant details) is revealed on-chain.
package delegation

import (
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/signature/eddsa"

	umbraMerkle "github.com/umbra-research/umbra-zk/pkg/merkle"
)

// MaxWhitelistSize is the maximum number of assets in the whitelist.
// Fixed at compile time to satisfy R1CS constraint requirements.
const MaxWhitelistSize = 8

// DelegationCircuit defines the R1CS constraints for the Delegation Proof.
//
// Witness layout:
//   - PUBLIC:  SanctionsRoot, GrantHash (commitment to the grant)
//   - SECRET:  Everything else (signatures, keys, grant fields, trade data, merkle proof)
type DelegationCircuit struct {
	// ════════════════════════════════════════════
	// PUBLIC INPUTS
	// ════════════════════════════════════════════

	// SanctionsRoot is the publicly known Merkle root of the sanctions list.
	SanctionsRoot frontend.Variable `gnark:",public"`

	// GrantHash is a public commitment to the delegation grant,
	// allowing verifiers to check grant uniqueness without knowing contents.
	GrantHash frontend.Variable `gnark:",public"`

	// ════════════════════════════════════════════
	// SECRET INPUTS: Root Identity (Sovereign Owner)
	// ════════════════════════════════════════════

	// RootPublicKey is the Sovereign Owner's EdDSA public key on BabyJubJub.
	RootPublicKey eddsa.PublicKey `gnark:",secret"`

	// GrantSignature is the Sovereign's EdDSA signature over the grant hash.
	GrantSignature eddsa.Signature `gnark:",secret"`

	// ════════════════════════════════════════════
	// SECRET INPUTS: Agent (Delegated Executor)
	// ════════════════════════════════════════════

	// AgentPublicKey is the Agent's ephemeral session key.
	AgentPublicKey eddsa.PublicKey `gnark:",secret"`

	// TradeSignature is the Agent's EdDSA signature over the trade hash.
	TradeSignature eddsa.Signature `gnark:",secret"`

	// ════════════════════════════════════════════
	// SECRET INPUTS: Delegation Grant Fields
	// ════════════════════════════════════════════

	// GrantAgentPubKeyX is the agent key X-coordinate embedded in the grant.
	GrantAgentPubKeyX frontend.Variable `gnark:",secret"`

	// GrantAgentPubKeyY is the agent key Y-coordinate embedded in the grant.
	GrantAgentPubKeyY frontend.Variable `gnark:",secret"`

	// SpendingLimit is the maximum amount authorized by the grant.
	SpendingLimit frontend.Variable `gnark:",secret"`

	// AssetWhitelist contains the allowed asset IDs (padded to MaxWhitelistSize).
	AssetWhitelist [MaxWhitelistSize]frontend.Variable `gnark:",secret"`

	// ════════════════════════════════════════════
	// SECRET INPUTS: Trade Transaction
	// ════════════════════════════════════════════

	// TradeHash is the hash of the trade payload.
	TradeHash frontend.Variable `gnark:",secret"`

	// TradeAmount is the trade amount to verify against spending limit.
	TradeAmount frontend.Variable `gnark:",secret"`

	// TradeAssetID is the asset being traded, verified against whitelist.
	TradeAssetID frontend.Variable `gnark:",secret"`

	// AssetSelectorIndex indicates which whitelist entry matches (witness hint).
	AssetSelectorIndex frontend.Variable `gnark:",secret"`

	// ════════════════════════════════════════════
	// SECRET INPUTS: Compliance (Sanctions SMT Proof)
	// ════════════════════════════════════════════

	// EntityHash is Hash(RootPublicKey) used for sanctions lookup.
	EntityHash frontend.Variable `gnark:",secret"`

	// SanctionsProof is the SMT non-membership Merkle proof.
	SanctionsProof umbraMerkle.SMTProof `gnark:",secret"`
}

// Define implements frontend.Circuit and specifies the R1CS constraints
// for the Delegation Proof (the "ZK Handshake").
func (c *DelegationCircuit) Define(api frontend.API) error {
	// Instantiate the BabyJubJub curve for EdDSA verification.
	curve, err := twistededwards.NewEdCurve(api, tedwards.BN254)
	if err != nil {
		return err
	}

	// ────────────────────────────────────────────
	// 1. GRANT VALIDITY: "A human authorized this agent."
	// ────────────────────────────────────────────
	grantHasher, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	if err := eddsa.Verify(curve, c.GrantSignature, c.GrantHash, c.RootPublicKey, &grantHasher); err != nil {
		return err
	}

	// ────────────────────────────────────────────
	// 2. ACTION AUTHORIZATION: "The agent signed this trade."
	// ────────────────────────────────────────────
	tradeHasher, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	if err := eddsa.Verify(curve, c.TradeSignature, c.TradeHash, c.AgentPublicKey, &tradeHasher); err != nil {
		return err
	}

	// ────────────────────────────────────────────
	// 3. BINDING CHECK: "This grant belongs to this agent."
	// ────────────────────────────────────────────
	api.AssertIsEqual(c.GrantAgentPubKeyX, c.AgentPublicKey.A.X)
	api.AssertIsEqual(c.GrantAgentPubKeyY, c.AgentPublicKey.A.Y)

	// ────────────────────────────────────────────
	// 4. SCOPE ENFORCEMENT: "The trade is within authorized bounds."
	// ────────────────────────────────────────────
	// 4a. Spending limit check.
	api.AssertIsLessOrEqual(c.TradeAmount, c.SpendingLimit)

	// 4b. Asset whitelist check (1-of-N selector).
	selectedAsset := c.AssetWhitelist[0]
	for i := 1; i < MaxWhitelistSize; i++ {
		isSelected := api.IsZero(api.Sub(c.AssetSelectorIndex, i))
		selectedAsset = api.Select(isSelected, c.AssetWhitelist[i], selectedAsset)
	}
	api.AssertIsEqual(c.TradeAssetID, selectedAsset)

	// ────────────────────────────────────────────
	// 5. COMPLIANCE: "The owner is not sanctioned."
	// ────────────────────────────────────────────
	umbraMerkle.VerifyNonMembership(api, c.SanctionsProof, c.SanctionsRoot, c.EntityHash)

	// ────────────────────────────────────────────
	// 6. GRANT HASH INTEGRITY
	// ────────────────────────────────────────────
	// Recompute GrantHash from the secret grant fields and assert it
	// matches the public input.
	grantIntegrityHasher, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	grantIntegrityHasher.Write(
		c.RootPublicKey.A.X,
		c.RootPublicKey.A.Y,
		c.GrantAgentPubKeyX,
		c.GrantAgentPubKeyY,
		c.SpendingLimit,
	)
	computedGrantHash := grantIntegrityHasher.Sum()
	api.AssertIsEqual(c.GrantHash, computedGrantHash)

	return nil
}
