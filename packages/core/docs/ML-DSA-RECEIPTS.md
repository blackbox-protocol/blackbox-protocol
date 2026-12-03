# ML-DSA receipts (GREEN-2 #35a)

Status: PREVIEW. Single-signer COSE_Sign1 receipts only.

## Identifiers

| COSE `alg` (protected header label 1) | parameter set | public key | signature |
|---|---|---|---|
| -48 | ML-DSA-44 | 1312 bytes | 2420 bytes |
| -49 | ML-DSA-65 | 1952 bytes | 3309 bytes |
| -50 | ML-DSA-87 | 2592 bytes | 4627 bytes |

The numbers are the ones named in draft-ietf-cose-dilithium; they were not re-checked against the IANA registry
in this repository. Sizes are FIPS 204 Table 2.

## Signing bytes

Exactly as for EdDSA and ES256 receipts:

    Sig_structure = CBOR ["Signature1", protected_bytes, h'', payload]     (RFC 9052 section 4.4, deterministic CBOR)

The signature is pure ML-DSA over those bytes: ML-DSA.Sign(sk, M = Sig_structure, ctx = empty string)
(FIPS 204 Algorithm 2, external interface), hedged by default; verification is ML-DSA.Verify with the empty
context (Algorithm 3). The protected header is the closed map of the receipt profile (`alg`, `issuer_id`,
`key_version`, `nonce`, `counter`, `timestamp`, `bundle_version`, optional `stream_id`, `receipt_kind`,
`prev_hash`); the unprotected map must be empty.

## Checks the verifier makes

- The signature length must be the one the protected-header `alg` fixes (64 bytes unless the header names
  ML-DSA), checked while parsing; so an EdDSA or ES256 signature under an ML-DSA label, or an ML-DSA signature
  under a classical or other ML-DSA label, is refused before any signature check.
- The public key bound to the signer's key id must have the parameter set's length.
- The signature must verify with the verifier function in `VerificationContext.mlDsaVerifier`. The core package
  holds no ML-DSA implementation; without that function an ML-DSA receipt fails the cryptographic axis with
  `ML_DSA_VERIFIER_NOT_SUPPLIED`.
- All other axes (semantic, authorization, temporal, revocation, replay, chain) are unchanged.

## Implementation

- Core: `src/cose.ts` (identifiers, lengths), `src/verifier.ts` (dispatch), `src/ml-dsa.ts`
  (`issueMlDsaAttestation`, subpath `@blackbox/core/ml-dsa`; not in the package root or the browser build).
- Pinned implementation: `@noble/post-quantum` 0.7.1 through `@blackbox/pqsig`, `src/receipts.ts`
  (`issueMlDsaReceipt`, `verifyMlDsaReceipt`, `mlDsaReceiptVerifier`).
- Tests: `packages/pqsig/tests/green2-mldsa-receipts.test.ts` (G2-PQ-1..7).

## Not supported (excluded, never reported as passed)

- HashML-DSA (pre-hash) and the internal interface: no COSE identifier here; such signatures are not receipts.
  The NIST vectors of those groups are counted as excluded by G2-PQ-6.
- ML-DSA in multi-signer (COSE_Sign) receipts: the per-signer header accepts EdDSA, ES256 and ESP256 only.
- `verifyAttestationSequence` and the multi-signer verifier do not take an ML-DSA verifier; an ML-DSA receipt
  fails there.

## Second implementation (#35b)

`packages/pqsig/tests/green2-mldsa-interop.test.ts` checks the profile against the OpenSSL 3.5 command line (the copy
shipped with Git for Windows, OpenSSL 3.5.6 here): the same seed gives the same public key; an OpenSSL signature over
the Sig_structure passes the core verifier; a receipt from the pinned library is accepted by OpenSSL; a changed byte or
a non-empty context is refused. Only pure ML-DSA with the empty context is compared; nothing else is claimed.
