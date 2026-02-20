package delegation

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"

	umbraMerkle "github.com/umbra-research/umbra-zk/pkg/merkle"
)

// WitnessBuilder helps construct a DelegationCircuit witness with clear
// separation of public and secret inputs.
type WitnessBuilder struct {
	circuit DelegationCircuit
}

// NewWitnessBuilder creates a new builder for constructing circuit witnesses.
func NewWitnessBuilder() *WitnessBuilder {
	return &WitnessBuilder{}
}

// SetPublicInputs sets the public witness fields.
//
// These values are visible to the verifier (on-chain smart contract):
//   - sanctionsRoot: current Merkle root of the sanctions list
//   - grantHash:     commitment to the delegation grant
func (wb *WitnessBuilder) SetPublicInputs(
	sanctionsRoot frontend.Variable,
	grantHash frontend.Variable,
) *WitnessBuilder {
	wb.circuit.SanctionsRoot = sanctionsRoot
	wb.circuit.GrantHash = grantHash
	return wb
}

// SetRootIdentity sets the Sovereign Owner's secret key and signature.
//
// These fields are NEVER revealed on-chain:
//   - pubKey:          the Root Identity's EdDSA public key
//   - grantSignature:  the Root's signature over the grant hash
func (wb *WitnessBuilder) SetRootIdentity(
	pubKey eddsa.PublicKey,
	grantSignature eddsa.Signature,
) *WitnessBuilder {
	wb.circuit.RootPublicKey = pubKey
	wb.circuit.GrantSignature = grantSignature
	return wb
}

// SetAgentIdentity sets the Agent's ephemeral session key and trade signature.
//
// These fields are NEVER revealed on-chain:
//   - pubKey:         the Agent's EdDSA session public key
//   - tradeSignature: the Agent's signature over the trade hash
func (wb *WitnessBuilder) SetAgentIdentity(
	pubKey eddsa.PublicKey,
	tradeSignature eddsa.Signature,
) *WitnessBuilder {
	wb.circuit.AgentPublicKey = pubKey
	wb.circuit.TradeSignature = tradeSignature
	return wb
}

// SetGrantFields sets the secret delegation grant parameters.
//
// These define the agent's authorized scope:
//   - agentPubKeyX, agentPubKeyY: agent key embedded in the grant
//   - spendingLimit:              max amount authorized
//   - assetWhitelist:             allowed assets (padded to MaxWhitelistSize)
func (wb *WitnessBuilder) SetGrantFields(
	agentPubKeyX frontend.Variable,
	agentPubKeyY frontend.Variable,
	spendingLimit frontend.Variable,
	assetWhitelist [MaxWhitelistSize]frontend.Variable,
) *WitnessBuilder {
	wb.circuit.GrantAgentPubKeyX = agentPubKeyX
	wb.circuit.GrantAgentPubKeyY = agentPubKeyY
	wb.circuit.SpendingLimit = spendingLimit
	wb.circuit.AssetWhitelist = assetWhitelist
	return wb
}

// SetTradeData sets the trade transaction details.
//
//   - tradeHash:          hash of the full trade payload
//   - tradeAmount:        amount being traded
//   - tradeAssetID:       asset being traded
//   - assetSelectorIndex: which whitelist entry matches this asset
func (wb *WitnessBuilder) SetTradeData(
	tradeHash frontend.Variable,
	tradeAmount frontend.Variable,
	tradeAssetID frontend.Variable,
	assetSelectorIndex frontend.Variable,
) *WitnessBuilder {
	wb.circuit.TradeHash = tradeHash
	wb.circuit.TradeAmount = tradeAmount
	wb.circuit.TradeAssetID = tradeAssetID
	wb.circuit.AssetSelectorIndex = assetSelectorIndex
	return wb
}

// SetComplianceData sets the sanctions non-membership proof.
//
//   - entityHash:     Hash(RootPublicKey) for sanctions lookup
//   - sanctionsProof: SMT non-membership Merkle proof
func (wb *WitnessBuilder) SetComplianceData(
	entityHash frontend.Variable,
	sanctionsProof umbraMerkle.SMTProof,
) *WitnessBuilder {
	wb.circuit.EntityHash = entityHash
	wb.circuit.SanctionsProof = sanctionsProof
	return wb
}

// Build returns the constructed DelegationCircuit ready for proving.
func (wb *WitnessBuilder) Build() *DelegationCircuit {
	return &wb.circuit
}
