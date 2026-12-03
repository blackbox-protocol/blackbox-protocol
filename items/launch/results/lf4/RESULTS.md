# LF4 results: Token Status List (JWT) on BBP-TSL-JWT-CORPUS-v1 (TEST receipt)

Copyright Black Box Protocol. Run under items/launch/LF4-TSL-ADAPTERS-PREREG.md (base text plus A1-A3), frozen mapping LF4-CASE-CHECKS.json, after the corpus was cleared by both reviewers and the Chair granted execution on A2 (45: "settle the zod path and run it", done in A3). The run directory tsl-sdjwt-vc/ holds controls.json (12 of 12), provenance.json, summary.json, evidence.json, adapter-lines.json, raw/ and a TEST-key receipt.cbor, re-verified at the end of the run: true. runStatus COMPLETE (no inconclusive case). Install identity identical before and after.

**Scope, on every figure.**
- This arm is one library's combined path, `@sd-jwt/sd-jwt-vc` 0.25.1 calling its own dependency `@owf/token-status-list` 0.9.0, not a comparison between libraries. The mapping cites per check which of the two packages is responsible (token-status-list for typ, sub, the claim schema, lst and the index; sd-jwt-vc for invoking the status-list signature check and the time checks; @sd-jwt/core for the Referenced Token), so a finding can be traced to the package that owns it.
- KB-v1 wording, as the Chair framed it: the run measures the combined library-and-adapter handling. Signature computation for both tokens is the adapter's (node:crypto Ed25519) with configured keys; the library's part is to call the verifier and reject on false. Status-issuer trust (TSL-10) originates in the adapter and is not credited to the library.
- Status-list validation, not retrieval: statuslists/INDEX.json maps each uri to a local file; no HTTP, Accept negotiation, caching or ttl is exercised.
- A matching REJECT is not shown to be for the registered reason; the library messages below are read, not graded. Black Box wrote the corpus. TEST key. R3: DELEGATED_TO_CALLER appears as NOT_SUPPORTED in the receipt schema; only the signed detail, rule=NORM-PROC-4.4c, distinguishes the two outcomes.

## Figures (as predicted before the run: 15 graded, TSL-12 NOT_SUPPORTED, TSL-13 DELEGATED_TO_CALLER)
**Corroboration first.** For 11 of the 13 graded REJECTs the library's own message names the registered check (first line, or the issue line under a JoseValidationError): TSL-01, 02, 03, 04, 06, 07, 08, 09, 11, 14, 15. The other two, TSL-05 and TSL-10, are signature failures whose false came from the adapter's verifier. For this arm, 11 of 13 graded REJECTs have library-generated diagnostic messages corroborating the registered check. The remaining two are adapter-originated signature failures propagated by the library. Diagnostic corroboration strengthens the evidence for the rejection reason but does not constitute independent proof of the complete causal execution path.

**Overall outcome grading:** 15 graded cases, all 15 matching their registered expectations. That 15 is made of:

| Assessment category | Cases | Observed |
|---|---|---|
| Draft-derived negative expectations | 10: TSL-01, 03, 04, 05, 06, 07, 08, 09, 11, 15 | 10 matching REJECTs (9 decided by the library; TSL-05's signature false came from the adapter's verifier) |
| Profile-policy negative expectations, graded | 3: TSL-02, TSL-14 (only 0x00), TSL-10 (configured trust) | 3 matching REJECTs: TSL-02 and TSL-14 by the library's default statusValidator, whose acceptance policy (0x00 only) agrees with CF4-TSL-P1 (a policy agreement, not draft compliance); TSL-10 via the adapter's verifier with the configured key, not credited to the library |
| Profile-policy case, not supported | 1: TSL-12 (status claim required) | NOT_SUPPORTED; native ACCEPT (the library checks status only when a status claim is present, which draft-21 allows) |
| Field-presence case left to the caller | 1: TSL-13 (idx, no uri) | DELEGATED_TO_CALLER: the library called the caller's fetcher with no uri and the run ended on that adapter fault |
| Positive corpus controls | 2: TSL-C01, TSL-C02 (2-bit packing) | 2 matching ACCEPTs |
| Total | 17 | |

- **No graded mismatch against the draft-derived expectations was observed.** Separately, all three graded profile-policy cases matched the profile.
- **Blanket-rejection guard:** both corpus controls ACCEPTED, and the run's CTRL-GOOD-BITS4 (bits 4, status 0 among non-zero neighbours) ACCEPTED.

## Per case (library messages, read only)
| Case | Registered | Observed | Library error class and message |
|---|---|---|---|
| TSL-C01 | ACCEPT | ACCEPT | |
| TSL-C02 | ACCEPT | ACCEPT | |
| TSL-01 | REJECT | REJECT | SdJwtError STATUS_INVALID "Status is not valid" |
| TSL-02 (policy) | REJECT | REJECT | SdJwtError STATUS_INVALID "Status is not valid" |
| TSL-03 | REJECT | REJECT | StatusListError "Index out of bounds: 100 is not an index of a list of 16 statuses" |
| TSL-04 | REJECT | REJECT | JoseValidationError "Error during verification of the JWT claims." / issue "sub: ... does not match the expected value ... (claim_value_mismatch)" |
| TSL-05 | REJECT | REJECT | StatusListError "Status List JWT verification failed: Verify Error: Invalid JWT Signature" (false from the adapter's verifier) |
| TSL-06 | REJECT | REJECT | StatusListError "... Verify Error: JWT is expired" |
| TSL-07 | REJECT | REJECT | JoseValidationError "Invalid JWS protected header" / issue "typ: typ must be statuslist+jwt (invalid_typ)" |
| TSL-08 | REJECT | REJECT | JoseValidationError "Invalid JWT payload" / issue "status_list.bits: ... expected 1, 2, 4 or 8" |
| TSL-09 | REJECT | REJECT | StatusListValidationError "The status list cannot be decompressed" |
| TSL-10 (policy) | REJECT | REJECT | StatusListError "... Invalid JWT Signature" (false from the adapter's verifier with the configured key) |
| TSL-11 | REJECT | REJECT | JwtTimeClaimError JWT_EXPIRED "Verify Error: JWT is expired" |
| TSL-12 (policy) | REJECT | NOT_SUPPORTED (native ACCEPT) | |
| TSL-13 | REJECT | DELEGATED_TO_CALLER | adapter fault URI_ABSENT |
| TSL-14 (policy) | REJECT | REJECT | SdJwtError STATUS_INVALID "Status is not valid" |
| TSL-15 | REJECT | REJECT | JoseValidationError "Invalid JWT payload" / issue "status_list: expected object, received undefined (missing_value)" |

For every graded REJECT the library's own message (its first line, or for the JoseValidationError cases the issue line under it, recorded in adapter-lines.json) names the registered check, except TSL-05 and TSL-10, whose signature failure comes from the adapter's verifier and is propagated by the library. This is read, not graded.

Nothing here is a claim about either package beyond these cases, this configuration and these versions; these figures are not a conformance rating.

Revision 1 (Chair LF4-R01, LF4-R02; 45's two notes on 4453d78): figures restated by assessment category with the composition of the 15; corroboration figure (11 of 13) leads. The R3 sentence in the scope is the full one (it was abbreviated only in the review message). No outcome or run file changed. Revision 2 (Chair LF4-R03): the corroboration sentence replaced with the Chair's text; corroboration is not causal proof.
