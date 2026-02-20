// Package types defines the domain objects for the Umbra-ZK protocol.
// These types are used outside the ZK circuit for key generation, signing,
// serialization, and off-chain validation.
package types

import (
	"crypto/rand"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/twistededwards/eddsa"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/hash"
)

// ScopeMask defines the bitmask for allowed agent actions.
type ScopeMask uint32

const (
	ScopeTrade    ScopeMask = 0x01
	ScopeTransfer ScopeMask = 0x02
	ScopeWithdraw ScopeMask = 0x04
)

// DelegationGrant is the off-chain representation of a delegation grant,
// signed by the Sovereign Owner to authorize an AI Agent.
type DelegationGrant struct {
	GrantID        [32]byte // Unique nonce
	RootPublicKey  eddsa.PublicKey
	AgentPublicKey eddsa.PublicKey
	ScopeMask      ScopeMask
	AssetWhitelist [][32]byte // Contract address hashes
	SpendingLimit  *big.Int
	Expiration     uint64
	RevocationRoot [32]byte
}

// TradeTransaction represents a trade action signed by the Agent.
type TradeTransaction struct {
	AssetID   [32]byte
	Amount    *big.Int
	Recipient [32]byte
	Nonce     uint64
	Timestamp uint64
}

// KeyPair holds an EdDSA key pair on the BabyJubJub curve.
type KeyPair struct {
	PrivateKey eddsa.PrivateKey
	PublicKey  eddsa.PublicKey
}

// GenerateKeyPair creates a new EdDSA key pair on BabyJubJub.
func GenerateKeyPair() (*KeyPair, error) {
	privateKey, err := eddsa.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		PrivateKey: *privateKey,
		PublicKey:  privateKey.PublicKey,
	}, nil
}

// SignMessage signs a message using EdDSA on BabyJubJub with Poseidon hash (MiMC for gnark-crypto).
func SignMessage(privKey *eddsa.PrivateKey, msg []byte) ([]byte, error) {
	sig, err := privKey.Sign(msg, hash.MIMC_BN254.New())
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// CurveID returns the BabyJubJub curve identifier used by the protocol.
func CurveID() tedwards.ID {
	return tedwards.BN254
}
