## Compile-only negative probe for the FRI migration prove capability.
##
## Under `plonky3-app-verify-only` this module must fail to compile because the
## prove API is not declared. Under the prover profile it must compile, proving
## the negative check does not fail for unrelated reasons.

import ./halo2_kzg_migration_fri
import rustcrypto/algorithm/plonky3_app

proc halo2KzgMigrationFriProveProbe*(
    witness, expectedValues: openArray[byte]
  ): Plonky3Proof =
  Halo2KzgMigrationFri.prove(witness, expectedValues)
