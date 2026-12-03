# LF6 results: OpenID4VCI key proofs on BBP-OID4VCI-PROOF-CORPUS-v1 (TEST receipt)

Copyright Black Box Protocol. Run under items/launch/LF6-VCI-ADAPTER-PREREG.md (base text plus A1 and A2, CLEAR from both reviewers on A2), frozen mapping LF6-CASE-CHECKS.json (sha256 f3b2fa5b…c9f3), runner packages/referee/tools/lf6-run.ts.
- **Run directory** vci-openid4vc/ holds:
  - controls/ and controls.json, run FIRST: 15 of 15 as registered, host-clock copy 2 of 2;
  - provenance.json (pre-registration sha256 47d4a2d2…e3a7, adapter b24f2fce…, lockfile cde06a82…, pinned library dists);
  - summary.json, evidence.json, adapter-lines.json, raw/;
  - a TEST-key receipt.cbor (sha256 bb9f1649…a3e4), re-verified at the end of the run: true.
- **Run state:** runStatus COMPLETE (no inconclusive case). Install identity identical before and after.

**Scope, on every figure (the registered reporting lines).**
- **VCI-Q1:** P-09 tests the registered issuer that has a Nonce Endpoint and issued c_nonce; it is not evidence that every JWT proof needs a nonce.
- **VCI-Q2:** P-13 is read against the registered client and authorization context; iss is not universally mandatory.
- **P-12 is NOT_SUPPORTED:** the invoked operation does not consume the issuer algorithm restriction (proof_signing_alg_values_supported). Its native verdict is shown below and not graded.
- **P-01 and P-02:** P-01 is a matching library REJECT caused by compact-JWT structural validation before the algorithm-specific check is reached; it provides no evidence of ALG_NOT_NONE enforcement. P-02 exercises the generic symmetric-algorithm guard. Neither case demonstrates enforcement of the issuer's advertised algorithm restriction.
- **ALG_NOT_NONE:** AVAILABLE but unexercised in this arm: the library has the check (zJwsAlg) on the invoked path, but this arm only shows that it rejects a compact JWT with an empty signature segment.
- **Time window:** the library's past iat window is 360 s (MAX_PROOF_AGE_SECONDS 300 plus skew 60). This is established by the −360 s / −361 s boundary controls, not by a corpus case. The profile's window is 300 s. No graded case exercises the difference.
- **P-17 is a profile-policy case** (CF7-VCI-P1's iat window). An outcome on it is a disagreement with the profile, never a defect.
- **Adapter's part:**
  - The proof loop and the aggregation over proofs.jwt are the adapter's, not the library's (P-C02, P-16). P-14 and P-15 are enforced by the library's parse schema before that loop and are library-credited.
  - Signature computation is the adapter's (ES256/ES384, node:crypto), with the key the library took from the header.
- **One library's path:** `@openid4vc/openid4vci` 0.11.0 on `@owf/jose` 0.9.0. Not a comparison between libraries.
- **Limits:** a matching REJECT is not shown to be for the registered reason; library messages are read, not graded. Black Box wrote the corpus. TEST keys and TEST signing key.

## Path finding on P-01 (reported, not re-graded)
P-01 (header alg "none", empty signature segment) was REJECTed by the library, so the outcome matches its registration. It was rejected at a different place from the one R1 registered:
- **Registered (R1):** `zJwsAlg` during proof decoding.
- **Observed:** the request parse. `Openid4vciIssuer.parseCredentialRequest` validates every `proofs.jwt` entry with `zCompactJwt` (vci 655, 1649). That is `zCompactSerialization("jwt", 3)` (jose 1420), which refuses any empty segment (jose 468-476): "proofs.jwt.0: Not a valid compact JWT (invalid_format)".
- **Why R1 missed it:** R1 read the verify path only, so the parse step's structural check rejects P-01 first and `zJwsAlg` is never reached.
- **Consequence:** P-01's REJECT is library-decided, but it is **not evidence for ALG_NOT_NONE**. It is a structural rejection, the KB-v1 lesson recorded in the clearance request. The graded figures below keep the frozen mapping. Whether P-01 should be re-credited to compact-JWT structure is for the reviewers.

## Figures (as predicted before the run: 18 of 19 eligible, P-12 NOT_SUPPORTED)
**Corroboration first.**
- For 14 of the 16 graded REJECTs, the library's own message names the registered check: P-02, 03, 04, 05, 06, 07, 08, 09, 10, 13, 14, 15, 16, 17.
- The two uncorroborated REJECTs are P-11 and P-01, and they are uncorroborated in different ways:
  - **P-11:** a signature failure whose false came from the adapter's verifyJws. The library enforced a false it did not compute; no library message can name the check.
  - **P-01:** the library's own message names the structural problem (compact-JWT format, empty segment), not the registered check (ALG_NOT_NONE). This is a library rejection for a different reason, not a missing message.
- For this arm, 14 of 16 graded REJECTs have library-generated diagnostic messages corroborating the registered check. Diagnostic corroboration strengthens the evidence for the rejection reason but does not constitute independent proof of the complete causal execution path.

**Figures, always shown together (LF6-R01):**

| Figure | Value | Qualification |
|---|---|---|
| Overall outcome agreement | 18/18 | graded cases matching their registered expectations |
| Ordinary case grading | 16/16 | all 16 are REJECT expectations; never shown without the two pair rows and the positive-control qualification below |
| P-C01 / P-10 nonce discrimination | discriminates | P-C01 ACCEPT, P-10 REJECT (nonce mismatch) |
| P-C02 / P-16 multiple-proof discrimination | discriminates | P-C02 ACCEPT, P-16 REJECT (second proof's nonce); the iteration over proofs is the adapter's, each proof's verdict the library's |
| Registered pairs discriminating | 2/2 | |
| NOT_SUPPORTED | P-12, native ACCEPT | the invoked operation does not consume the issuer algorithm restriction |

- **Positive-control qualification:** the only two ACCEPT expectations are the corpus controls P-C01 and P-C02, both pair members. A library that rejected everything would score 16/16 on the ordinary cases; it would fail both pairs.

**Overall outcome grading:** 18 graded cases, all 18 matching their registered expectations. That 18 is made of:

| Assessment category | Cases | Observed |
|---|---|---|
| Spec-derived negative expectations | 15: P-01 to P-11, P-13 to P-16 | 15 matching REJECTs (P-11's signature false from the adapter's verifyJws; P-01 by the parse step's compact-JWT check, not by the alg guard) |
| Profile-policy negative expectation, graded | 1: P-17 (iat window) | 1 matching REJECT (iat 3600 s in the future; the library's future limit is 60 s, so it agrees with the profile here) |
| Issuer allow-list case, not supported | 1: P-12 (ES384 not in [ES256]) | NOT_SUPPORTED; native ACCEPT (one proof verified): the invoked operation does not consume the issuer algorithm restriction |
| Positive corpus controls | 2: P-C01, P-C02 (two proofs) | 2 matching ACCEPTs (P-C02: both proofs verified, the loop being the adapter's) |
| Total | 19 | |

- **No graded mismatch against the spec-derived expectations was observed.** Separately, the graded profile-policy case matched the profile.
- **Blanket-rejection guard:** both corpus controls were ACCEPTED (the only 2 ACCEPT cases of 19, both pair members: P-C01/P-10, P-C02/P-16). The run's CTRL-GOOD and CTRL-GOOD-ES384 were ACCEPTED.

## Per case (library messages, read only)
| Case | Registered | Observed | Terminating error and the library's message |
|---|---|---|---|
| P-C01 | ACCEPT | ACCEPT | 1 proof verified |
| P-C02 | ACCEPT | ACCEPT | 2 proofs verified (adapter loop) |
| P-01 | REJECT | REJECT | invalid_credential_request ← ValidationError "proofs.jwt.0: Not a valid compact JWT (invalid_format)" (parse; see the path finding) |
| P-02 | REJECT | REJECT | invalid_proof ← JoseAlgorithmNotAllowedError "The JWS uses the symmetric algorithm 'HS256'" |
| P-03 | REJECT | REJECT | invalid_proof ← JoseValidationError "typ: typ must be openid4vci-proof+jwt (invalid_typ)" |
| P-04 | REJECT | REJECT | invalid_proof ← JoseValidationError "jwk: Both 'jwk' and 'kid' are defined. Only one is allowed" |
| P-05 | REJECT | REJECT | invalid_proof ← JoseSignerError "The header identifies the signer in 2 ways ('x5c', 'jwk')" |
| P-06 | REJECT | REJECT | invalid_proof ← JoseValidationError "Invalid JWT payload - aud: ... (missing_value)" |
| P-07 | REJECT | REJECT | invalid_proof ← JoseValidationError "aud: ... does not match the expected value ... (claim_value_mismatch)" |
| P-08 | REJECT | REJECT | invalid_proof ← JoseValidationError "Invalid JWT payload - iat: expected a NumericDate ... (missing_value)" |
| P-09 (VCI-Q1) | REJECT | REJECT | invalid_proof ← JoseValidationError "nonce: The token has no 'nonce' claim ... (claim_missing)" |
| P-10 | REJECT | REJECT | invalid_proof ← JoseValidationError "nonce: ... does not match the expected value (claim_value_mismatch)" |
| P-11 | REJECT | REJECT | invalid_proof ← JoseSignatureVerificationError (false from the adapter's verifyJws with the header key) |
| P-12 | REJECT | NOT_SUPPORTED (native ACCEPT) | the invoked operation does not consume the issuer algorithm restriction |
| P-13 (VCI-Q2) | REJECT | REJECT | invalid_proof ← JoseValidationError "iss: 'some-other-client' does not match the expected value 'bbp-wallet-client'" |
| P-14 | REJECT | REJECT | invalid_credential_request ← ValidationError "proofs.jwt: expected array to have >=1 items (too_small)" (parse; library) |
| P-15 | REJECT | REJECT | invalid_credential_request ← ValidationError "The 'proofs' object ... should contain exactly one attribute" (parse; library) |
| P-16 | REJECT | REJECT | invalid_proof ← JoseValidationError "nonce: ... does not match" (second proof; first verified; the loop is the adapter's) |
| P-17 (policy) | REJECT | REJECT | invalid_proof ← JoseValidationError "iat: '2026-06-01T01:00:00.000Z' is in the future (not_yet_valid)" |

Nothing here is a claim about the package beyond these cases, this configuration and these versions. These figures are not a conformance rating.

## Revision 1 (LF6-REV1: Chair LF6-R01, LF6-R02; 45)
- Reporting only. No rerun, no regrade; no outcome, run file or graded figure changed.
- **LF6-R01:** the figures table above (overall 18/18, ordinary 16/16, both pairs discriminating 2/2, P-12 NOT_SUPPORTED) is shown together.
- **LF6-R02:** the P-01/P-02 scope line was replaced with the Chair's text.
- **45:** the ALG_NOT_NONE note was added, and the second uncorroborated REJECT (P-01) is named, with the difference from P-11's.
- **R1 erratum:** appended to LF6-VCI-ADAPTER-PREREG.md; the frozen R1 text is unchanged.
