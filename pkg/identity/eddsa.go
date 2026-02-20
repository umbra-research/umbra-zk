// Package identity provides ZK circuit gadgets for EdDSA signature
// verification on the BabyJubJub twisted Edwards curve.
//
// This package wraps gnark's standard EdDSA gadget and provides a clean
// interface for verifying signatures inside R1CS constraints.
package identity

import (
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/signature/eddsa"
)

// CurveID returns the BabyJubJub curve identifier used by the protocol.
func CurveID() tedwards.ID {
	return tedwards.BN254
}

// VerifySignature verifies an EdDSA signature inside the ZK circuit.
//
// It instantiates the BabyJubJub curve and a MiMC hasher, then delegates
// to gnark's eddsa.Verify. If the signature is invalid, the circuit is
// unsatisfiable.
//
// Parameters:
//   - api:       the gnark constraint system API.
//   - sig:       the EdDSA signature (R, S components as circuit variables).
//   - msg:       the message that was signed (as a circuit variable).
//   - pubKey:    the signer's public key (A point on BabyJubJub).
func VerifySignature(
	api frontend.API,
	sig eddsa.Signature,
	msg frontend.Variable,
	pubKey eddsa.PublicKey,
) error {
	curve, err := twistededwards.NewEdCurve(api, CurveID())
	if err != nil {
		return err
	}

	hFunc, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}

	return eddsa.Verify(curve, sig, msg, pubKey, &hFunc)
}
