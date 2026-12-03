# KB-v1 results: holder binding (KB-JWT), BBP-SDJWT-KB-CORPUS-v1 (TEST receipts)

Copyright Black Box Protocol. Run under items/launch/LF2-PROCESS-ADAPTERS-PREREG.md (base text plus A1-A9 with the A9 clarifications), mapping LF2-CASE-CHECKS-v2.json, after both reviewers cleared the corpus (items/launch/prereg-kb1/CLEARANCE-REQUEST.md) and the Chair's execution invariants KB-E1 to KB-E9. Each run directory holds controls.json, provenance.json, summary.json, evidence.json, adapter-lines.json, raw/ and a TEST-key receipt.cbor, re-verified at the end of the run: true for all four. runStatus is COMPLETE for all four (no inconclusive case). Controls passed first: sd-jwt-js and sd-jwt-js-latest 8 of 8, python-sd-jwt 3 of 3, a Rust SD-JWT library (held for disclosure) 2 of 2.

**Scope, on every figure.**
- Neither JS library independently derives the holder verification key from the credential's confirmation claim (A9). When the holder callback is reached, the adapter obtains the key from cnf.jwk and performs signature verification. KB-v1 measures the combined library-and-adapter handling of KB-JWTs, including content validation, SD-JWT hash binding (sd_hash) and signature-verification handling, subject to each version's registered capabilities. **Holder-key derivation is delegated to the adapter and is not credited as native library enforcement.**
- `alg`: KB-03 (alg none, empty signature part) is rejected by the library itself, before any callback, because the KB-JWT has no signature part (0.25.1 dist line 706, "Verify Error: Invalid JWT"; 0.19.0 dist line 342). That is not evidence of an alg rule: 0.25.1's allowedKeyBindingAlgorithms check (line 708) comes after it and is not reached, and no KB-v1 case presents a disallowed alg with a signature.
- The Ed25519 signature computation for the KB-JWT is the adapter's (node:crypto), not the library's. The library's part is to call the verifier with the KB-JWT and reject when it returns false. So the matching REJECTs on KB-04 and KB-05, and the ACCEPTs on KB-C01 and KB-C02, rest partly on adapter code (KB-E5).
- EdDSA holder keys and KB-JWTs only. Black Box wrote the corpus. Only two ACCEPT controls (KB-C01, KB-C02) guard against over-rejection, against 14 REJECT cases. A matching REJECT is not shown to be for the registered reason; the library messages are recorded below and are not graded. TEST key.
- R3: DELEGATED_TO_CALLER appears as NOT_SUPPORTED in the receipt; only the signed detail (rule=NORM-PROC-1.4c) tells them apart.

## Figures
- **@sd-jwt/core 0.25.1 (sd-jwt-js-latest):** 15 graded, **15 matched** their registered expectation. KB-02 DELEGATED_TO_CALLER. 0 not supported.
- **@sd-jwt/core 0.19.0 (sd-jwt-js, a KNOWN-VULNERABLE version, GHSA-f9j6-8p6x-r9j6, never a reference): it ACCEPTED a KB-JWT an hour old (KB-07), one an hour in the future (KB-08) and one made for another audience (KB-10).** These three are not graded, because this version takes no expected audience and no iat window, so the checks are unavailable to it (A6). For a relying party the effect is the same as ignoring the check: stale, future-dated and misdirected KB-JWTs are accepted unless the caller checks them. On the 12 cases it could be graded on, 12 matched. KB-02 DELEGATED_TO_CALLER.
- **python-sd-jwt and a Rust SD-JWT library (held for disclosure):** 0 of 16 eligible (their invoked operations do not do key binding). All 16 NOT_SUPPORTED. Native results are kept in their run directories without credit (KB-E7).
- As predicted at clearance, KB-02 (the only case without cnf) is the only DELEGATED_TO_CALLER, and no case came out 4b (KB-E6).

**What this run establishes.** With the adapter supplying the holder key and the Ed25519 verification, 0.25.1 rejected every KB-JWT defect in this corpus for which it was given the input, and accepted both valid presentations. Two independent methods agree on the delegation finding: the source read (A9: neither library derives the holder key from cnf) and the runtime behaviour on KB-02 (both libraries called the holder callback for a credential with no cnf).

**Rejection messages (read, not graded).** 0.25.1: for 7 of its 13 graded REJECTs the library's own message names the registered check (KB-01, 07, 08, 09, 10, 11, 13). KB-04 and KB-05 say "Invalid JWT Signature", but the false that caused it came from the adapter's verifier, so they are not counted. KB-03, 06, 12 and 14 carry generic messages ("Invalid JWT", "Invalid Key Binding Jwt"). 0.19.0: 4 of its 10 graded REJECTs (KB-01, 09, 11, 13); the same six are generic or adapter-caused. For those the rejection reason is not shown.

## Per case (JS adapters)
| Case | Registered | 0.19.0 | 0.25.1 | 0.25.1 message (not graded; 0.19.0 messages are in its adapter-lines.json) |
|---|---|---|---|---|
| KB-C01 | ACCEPT | ACCEPT | ACCEPT |  |
| KB-C02 | ACCEPT | ACCEPT | ACCEPT |  |
| KB-01 | REJECT | REJECT | REJECT | Key Binding JWT not exist |
| KB-02 | REJECT | DELEGATED_TO_CALLER | DELEGATED_TO_CALLER | Verify Error: Invalid JWT Signature |
| KB-03 | REJECT | REJECT | REJECT | Verify Error: Invalid JWT |
| KB-04 | REJECT | REJECT | REJECT | Verify Error: Invalid JWT Signature |
| KB-05 | REJECT | REJECT | REJECT | Verify Error: Invalid JWT Signature |
| KB-06 | REJECT | REJECT | REJECT | Invalid Key Binding Jwt |
| KB-07 | REJECT | NOT_SUPPORTED (native ACCEPT) | REJECT | Verify Error: Key Binding JWT is too old |
| KB-08 | REJECT | NOT_SUPPORTED (native ACCEPT) | REJECT | Verify Error: Key Binding JWT is not yet valid |
| KB-09 | REJECT | REJECT | REJECT | Verify Error: Invalid Nonce |
| KB-10 | REJECT | NOT_SUPPORTED (native ACCEPT) | REJECT | Verify Error: Invalid Key Binding audience |
| KB-11 | REJECT | REJECT | REJECT | Invalid sd_hash in Key Binding JWT |
| KB-12 | REJECT | REJECT | REJECT | Invalid Key Binding Jwt |
| KB-13 | REJECT | REJECT | REJECT | Invalid sd_hash in Key Binding JWT |
| KB-14 | REJECT | REJECT | REJECT | Invalid Key Binding Jwt |

KB-02: both libraries called the holder callback with a credential that has no cnf claim. The adapter recorded KEY_ABSENT and returned false, which the library propagated as a native REJECT. Enforcement of the confirmation-key requirement therefore originated in the adapter. Under A9 the observation is DELEGATED_TO_CALLER and earns no REJECT credit. This is consistent with the attribution applied to KB-04 and KB-05.

Neither JS comparator is described here as conforming to RFC 9901; these figures are not library-wide security or conformance ratings. Nothing here is a claim about any library beyond these cases, this configuration and these versions.

Revision 1 (Chair KB-R01, KB-R02 on 50ddd8b): opening scope paragraph replaced with the Chair's text; alg attribution for KB-03 added from source; KB-02 causal wording corrected. No outcome or run file changed.

Revision 2 (45 on 50ddd8b): the 0.19.0 line now leads with its three native ACCEPTs, not with 12 of 12; one sentence on what the run establishes; message corroboration counted (7 of 13 and 4 of 10); the two methods that agree on delegation named. No outcome or run file changed.

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `de965e18411a2fd3412b2482c10b8f3ca10d75229f7e34241ed626d5d84a2d50`. No receipt or evidence file is altered.
