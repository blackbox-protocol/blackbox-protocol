// SPDX-License-Identifier: Apache-2.0
// ML-DSA (FIPS 204) single-signer receipts: identifiers, sizes and issuance. Reachable as "@blackbox/core/ml-dsa".
// Not exported from the package root and not part of the browser build; this package holds no ML-DSA implementation.
// The caller supplies sign and verify (the pinned implementation is in @blackbox/pqsig, src/receipts.ts).
// Profile and signing bytes: docs/ML-DSA-RECEIPTS.md (GREEN-2 #35a).

import {
  buildProtectedHeadersBytes,
  isMlDsaAlg,
  ML_DSA_44_ALG,
  ML_DSA_65_ALG,
  ML_DSA_87_ALG,
  ML_DSA_ALGS,
  ML_DSA_SIZES,
} from "./cose.ts";
import { requireStreamId } from "./issuer.ts";
import type { MlDsaIssuanceInput } from "./types.ts";
// The builder-taking issuer is core-internal (./ml-dsa-issuer.ts): this subpath must offer no stream-less issuance path.
import { issueMlDsaAttestationWith } from "./ml-dsa-issuer.ts";

export { ML_DSA_44_ALG, ML_DSA_65_ALG, ML_DSA_87_ALG, ML_DSA_ALGS, ML_DSA_SIZES, isMlDsaAlg };
export type { MlDsaIssuanceInput, MlDsaVerificationContext, MlDsaVerifier } from "./types.ts";

/** S8-28 step 5: public ML-DSA issuance requires a stream ID; the legacy path is ./legacy-issuance.ts only. */
export function issueMlDsaAttestation(input: MlDsaIssuanceInput): Uint8Array {
  requireStreamId(input);
  return issueMlDsaAttestationWith(buildProtectedHeadersBytes, input);
}
