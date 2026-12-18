## Compile-only negative probe for the PLONK/BN254 migration FRI prove API.
##
## Under `plonky3-app-verify-only` this module must fail to compile because the
## prove API is not declared. Under the prover profile it must compile, proving
## the negative check does not fail for unrelated reasons.

import ./plonk_bn254_migration_fri
import rustcrypto/algorithm/plonky3_app

proc plonkBn254MigrationFriProveProbe*(
    witness, expectedValues: openArray[byte]
  ): Plonky3Proof =
  PlonkBn254AddFri.prove(witness, expectedValues)
