package delegation

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// TestDelegationCircuit_CompileOnly verifies the circuit compiles to R1CS.
// This is the foundational smoke test — if this fails, the circuit
// definition has structural issues.
func TestDelegationCircuit_CompileOnly(t *testing.T) {
	var circuit DelegationCircuit

	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit)
	if err != nil {
		t.Fatalf("Circuit compilation failed: %v", err)
	}

	nbConstraints := ccs.GetNbConstraints()
	t.Logf("DelegationCircuit compiled successfully:")
	t.Logf("  Constraints:    %d", nbConstraints)
	t.Logf("  Public inputs:  %d", ccs.GetNbPublicVariables())
	t.Logf("  Secret inputs:  %d", ccs.GetNbSecretVariables())

	if nbConstraints == 0 {
		t.Fatal("Circuit has zero constraints — likely a definition error")
	}
}
