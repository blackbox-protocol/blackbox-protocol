// SPDX-License-Identifier: Apache-2.0
//
// INTERNAL (S8-28 step 5): the legacy issuance entry. The issuance and cosign functions under their public names, with the
// stream ID OPTIONAL, so they can still write a legacy-shaped receipt (no stream_id) when none is supplied. It is NOT part of
// the public API: the package exports map does not list this file, and the root export does not re-export it (./internal.ts
// carries it as the `legacyIssuance` namespace, also unlisted). PUBLIC issuance requires a stream ID (./issuer.ts,
// ./ml-dsa.ts). Only callers whose purpose IS legacy bytes, or test callers not yet migrated, use this entry; every one is
// listed in ../LEGACY-ISSUANCE-CALLERS.md, and no shipped source file imports it. This is the one module outside cose.ts and
// internal.ts that names the permissive header builder. The verifier enforces S8-28 whatever built the bytes: a receipt
// with no stream_id is legacy and never a replay pass.
import { buildProtectedHeadersBytesPermissive } from "./cose.ts";
import {
  cosignAttestationUnchecked,
  cosignMixedAttestationUnchecked,
  issueAttestationWith,
  issueEs256AttestationWith,
  issueMixedMultiSignerAttestationWith,
  issueMultiSignerAttestationWith,
} from "./issuer.ts";
import { issueMlDsaAttestationWith } from "./ml-dsa-issuer.ts";
import { zeroizeSecretKey } from "./primitives.ts";
import type {
  CosignerInput,
  LegacyEs256IssuanceInput,
  LegacyIssuanceInput,
  LegacyMixedMultiSignerIssuanceInput,
  LegacyMlDsaIssuanceInput,
  LegacyMultiSignerIssuanceInput,
  SignerKeyInput,
} from "./types.ts";

// The Legacy* input types under the public names, so a caller on this entry keeps its own type annotations unchanged.
export type {
  LegacyEs256IssuanceInput as Es256IssuanceInput,
  LegacyIssuanceInput as IssuanceInput,
  LegacyMixedMultiSignerIssuanceInput as MixedMultiSignerIssuanceInput,
  LegacyMlDsaIssuanceInput as MlDsaIssuanceInput,
  LegacyMultiSignerIssuanceInput as MultiSignerIssuanceInput,
} from "./types.ts";

export function issueAttestation(input: LegacyIssuanceInput): Uint8Array {
  return issueAttestationWith(buildProtectedHeadersBytesPermissive, input);
}

export function issueEs256Attestation(input: LegacyEs256IssuanceInput): Uint8Array {
  return issueEs256AttestationWith(buildProtectedHeadersBytesPermissive, input);
}

export function issueMultiSignerAttestation(input: LegacyMultiSignerIssuanceInput): Uint8Array {
  return issueMultiSignerAttestationWith(buildProtectedHeadersBytesPermissive, input);
}

export function issueMixedMultiSignerAttestation(input: LegacyMixedMultiSignerIssuanceInput): Uint8Array {
  return issueMixedMultiSignerAttestationWith(buildProtectedHeadersBytesPermissive, input);
}

export function issueMlDsaAttestation(input: LegacyMlDsaIssuanceInput): Uint8Array {
  return issueMlDsaAttestationWith(buildProtectedHeadersBytesPermissive, input);
}

export function cosignAttestation(envelopeBytes: Uint8Array, cosigner: CosignerInput): Uint8Array {
  return cosignAttestationUnchecked(envelopeBytes, cosigner);
}

export function cosignMixedAttestation(envelopeBytes: Uint8Array, cosigner: SignerKeyInput): Uint8Array {
  return cosignMixedAttestationUnchecked(envelopeBytes, cosigner);
}

/** Same cleanup contract as the public variant: the caller's key buffer is zeroized after success or failure. */
export function issueAttestationWithSecretKeyCleanup(input: LegacyIssuanceInput): Uint8Array {
  try {
    return issueAttestation(input);
  } finally {
    zeroizeSecretKey(input.secretKey);
  }
}

export function issueMultiSignerAttestationWithSecretKeyCleanup(input: LegacyMultiSignerIssuanceInput): Uint8Array {
  try {
    return issueMultiSignerAttestation(input);
  } finally {
    zeroizeSecretKey(input.secretKey);
    for (const c of input.cosigners ?? []) zeroizeSecretKey(c.secretKey);
  }
}

export function cosignAttestationWithSecretKeyCleanup(envelopeBytes: Uint8Array, cosigner: CosignerInput): Uint8Array {
  try {
    return cosignAttestation(envelopeBytes, cosigner);
  } finally {
    zeroizeSecretKey(cosigner.secretKey);
  }
}
