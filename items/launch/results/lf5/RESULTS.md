# LF5 results: Token Status List (CWT) on BBP-TSL-CWT-CORPUS-v1 (TEST receipt)

Copyright Black Box Protocol. Run under items/launch/LF5-TSL-CWT-ADAPTER-PREREG.md (base text plus A1, CLEAR from both reviewers), frozen mapping LF5-CASE-CHECKS.json (sha256 2820f815…6321), runner packages/referee/tools/lf5-run.ts.
- **Run directory** tsl-owf-cwt/ holds:
  - controls/ and controls.json, run FIRST: 16 of 16 as registered, host-clock copy 3 of 3;
  - provenance.json (pre-registration sha256 ff163913…db18, adapter ac3db738…, lockfile 39d0fea3…, pinned library dists);
  - summary.json, evidence.json, adapter-lines.json, raw/;
  - a TEST-key receipt.cbor (sha256 57da48c1…d05b), re-verified at the end of the run: true.
- **Run state:** runStatus COMPLETE (no inconclusive case). Install identity identical before and after.

**Scope, on every figure.**
- **Adapter's role, wider than LF4:**
  - The adapter performs the **retrieval**: it reads claim 65535 for idx and uri, looks the uri up in statuslists/INDEX.json and reads the list file.
  - It also performs the **signature computation**: Ed25519 in the injected `sign1.verify`, with configured keys.
  - The library grades the validation of a list the adapter chose and fetched: COSE tag, typ, claims, time, sub binding, structure, decompression, index and status value, plus enforcing a false signature result.
  - This is wider than LF4's line, where the library itself called the fetcher with the uri it read. Here no library function reads claim 65535 (STATUS_LIST_FIELDS UNAVAILABLE), so the choice of list is also the adapter's.
- **Status-list validation only:** no HTTP, Accept negotiation, caching or ttl behaviour. SLT_TTL is structural ("MUST be a positive number").
- **Profile-policy cases:** CWT-02 and CWT-14 (only 0x00 accepted) and CWT-10 (configured status-issuer trust) test Black Box's profile CF8-TSL-CWT-P1, not a draft requirement. An outcome on them is a disagreement with the profile, never counted as a defect. Status-issuer trust (CWT-10) originates in the adapter and is not credited to the library.
- **One library's path:** `@owf/token-status-list` 0.9.0 on `@owf/cose` 0.9.0. Not a comparison between libraries.
- **Limits:** a matching REJECT is not shown to be for the registered reason; the library messages below are read, not graded. Black Box wrote the corpus. TEST key.

## Figures (as predicted before the run: 20 of 20 eligible, none NOT_SUPPORTED)
**Corroboration first.**
- For 15 of the 18 graded REJECTs, the library's own message names the registered check: CWT-01, 02, 03, 04, 06, 07, 08, 09, 11, 12, 13, 14, 16, 17, 18.
- The other three (CWT-05, CWT-10, CWT-15) are signature failures whose false came from the adapter's `sign1.verify`.
- For this arm, 15 of 18 graded REJECTs have library-generated diagnostic messages corroborating the registered check. The remaining three are adapter-originated signature failures propagated by the library. Diagnostic corroboration strengthens the evidence for the rejection reason but does not constitute independent proof of the complete causal execution path.

**Overall outcome grading:** 20 graded cases, all 20 matching their registered expectations. That 20 is made of:

| Assessment category | Cases | Observed |
|---|---|---|
| Draft-derived negative expectations | 15: CWT-01, 03, 04, 05, 06, 07, 08, 09, 11, 12, 13, 15, 16, 17, 18 | 15 matching REJECTs (13 decided by the library; for CWT-05 and CWT-15 the signature false came from the adapter's sign1.verify) |
| Profile-policy negative expectations, graded | 3: CWT-02, CWT-14 (only 0x00), CWT-10 (configured trust) | 3 matching REJECTs. CWT-02 and CWT-14 by the library's `verifyStatusValid` (status must be Valid, 0x00), which agrees with CF8-TSL-CWT-P1 (a policy agreement, not draft compliance). CWT-10 via the adapter's sign1.verify with the configured key, not credited to the library. |
| Positive corpus controls | 2: CWT-C01, CWT-C02 (2-bit packing) | 2 matching ACCEPTs |
| Total | 20 | |

- **No graded mismatch against the draft-derived expectations was observed.** Separately, all three graded profile-policy cases matched the profile.
- **Blanket-rejection guard:** both corpus controls were ACCEPTED, and the run's CTRL-GOOD and CTRL-GOOD-BITS4 (bits 4, status 0 among non-zero neighbours) were ACCEPTED.

## Per case (library messages, read only)
| Case | Registered | Observed | Library error class and message |
|---|---|---|---|
| CWT-C01 | ACCEPT | ACCEPT | |
| CWT-C02 | ACCEPT | ACCEPT | |
| CWT-01 | REJECT | REJECT | StatusListValidationError "Status for id '0' is not Valid (0), but is instead '1' (status_not_valid)" |
| CWT-02 (policy) | REJECT | REJECT | StatusListValidationError "... is instead '2' (status_not_valid)" |
| CWT-03 | REJECT | REJECT | StatusListValidationError "Index out of bounds: 200 is not an index of a list of 16 statuses (index_out_of_range)" |
| CWT-04 | REJECT | REJECT | StatusListError ← CwtClaimVerificationError "Subject (2): ... does not match the expected value ..." |
| CWT-05 | REJECT | REJECT | CoseInvalidSignatureError "The signature of the CWT could not be verified with the provided key" (false from the adapter's sign1.verify) |
| CWT-06 | REJECT | REJECT | StatusListError ← CwtClaimVerificationError "ExpirationTime (4): ... is in the past ... (expired)" |
| CWT-07 | REJECT | REJECT | StatusListError ← CoseValidationError "StatusListCwtProtectedHeaders - Typ (16): expected \"application/statuslist+cwt\"" |
| CWT-08 | REJECT | REJECT | StatusListError ← CwtPayloadDecodeError ← CoseValidationError "StatusListCbor - bits: ... none of the 4 options matches" |
| CWT-09 | REJECT | REJECT | StatusListValidationError "The status list cannot be decompressed ... incorrect header check (invalid_status_list)" |
| CWT-10 (policy) | REJECT | REJECT | CoseInvalidSignatureError (false from the adapter's sign1.verify with the configured key) |
| CWT-11 | REJECT | REJECT | StatusListError ← CwtPayloadDecodeError ← CoseValidationError "StatusListCbor - expected map, received undefined (missing_value)" |
| CWT-12 | REJECT | REJECT | StatusListError ← ... "StatusListCwtPayload - IssuedAt (6): Expected key 'IssuedAt (6)' to be defined (missing_value)" |
| CWT-13 | REJECT | REJECT | StatusListError ← CosePayloadInvalidStructureError "Expected a tagged COSE_Sign1 (tag 18) or COSE_Mac0 (tag 17) structure, but decoded an untagged array" |
| CWT-14 (policy) | REJECT | REJECT | StatusListValidationError "... is instead '3' (status_not_valid)" |
| CWT-15 | REJECT | REJECT | CoseInvalidSignatureError (Referenced Token; false from the adapter's sign1.verify) |
| CWT-16 | REJECT | REJECT | CwtClaimVerificationError "ExpirationTime (4): ... is in the past ... (expired)" (Referenced Token) |
| CWT-17 | REJECT | REJECT | StatusListError ← CoseValidationError "Typ (16): Expected key 'Typ (16)' to be defined (missing_value)" |
| CWT-18 | REJECT | REJECT | StatusListError ← CwtPayloadDecodeError ← CoseValidationError "TimeToLive (65534): expected number to be >0 (too_small)" |

For every graded REJECT except CWT-05, CWT-10 and CWT-15, the library's own message (recorded in adapter-lines.json) names the registered check. Those three are signature failures from the adapter's sign1.verify, propagated by the library. This is read, not graded.

Nothing here is a claim about either package beyond these cases, this configuration and these versions. These figures are not a conformance rating.

## Revision 1 (45, on ratification): what gives the 20/20 its teeth, and the breakdown

**The 20/20 figure stands next to the controls that show it could have failed** (all run FIRST, in tsl-owf-cwt/controls/, and all as registered):
- **CTRL-GOOD-BITS4** (bits 4, status 0 among non-zero neighbours) ACCEPT. It would catch bit mis-packing: a reader that unpacked the wrong nibble would see 3 or 5 and reject.
- **CTRL-REF-NOT-YET-VALID and CTRL-SLT-NOT-YET-VALID** REJECT with the registered time, and **ACCEPT on the host-clock copy** (the two-arm inversion). CTRL-GOOD inverts the other way: ACCEPT with the registered time, REJECT on the host clock. Together they would catch a silent fallback to the host clock on either token stage.
- **CHAR-UNTAGGED-SLT, CHAR-BITS3, CHAR-NO-IAT, CHAR-TTL0** REJECT, each with a library error class (StatusListError, caused by CosePayloadInvalidStructureError or by CwtPayloadDecodeError ← CoseValidationError). They show the rejection path for tag, bits, iat and ttl is reachable and attributable before any corpus case is graded.
- **The CDDL control run** (prereg-tsl2/CDDL-RUN-1.md, ratified): 18 of the 20 inputs carry a structurally valid status_list map (CWT-08 INVALID at bits; CWT-11 has no status_list). So the REJECTs of the other cases are not artefacts of a malformed StatusList structure.

**Breakdown of the draft-derived REJECTs.**
- Of the 15 draft-derived REJECTs, CWT-05 and CWT-15 are adapter-originated signature falses (the adapter's sign1.verify returned false and the library enforced it). So **13 are library-decided and draft-grounded**: CWT-01, 03, 04, 06, 07, 08, 09, 11, 12, 13, 16, 17, 18.
- **CWT-10 is both profile-policy and adapter-performed** (configured status-issuer trust, the false from the adapter's verify), as TSL-10 was in LF4. It is not credited to the library.
- CWT-02 and CWT-14 are profile-policy cases decided by the library's verifyStatusValid (a policy agreement, not draft compliance).

No outcome, run file or graded figure changed. This revision adds context only.
