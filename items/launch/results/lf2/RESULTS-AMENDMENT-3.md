# LF2 results, amendment 3 (45's review of amendment 1: source citations for every capability, H01/H02 pairing)

Copyright Black Box Protocol. Observations, receipts, RESULTS.md and amendments 1-2 are unchanged. 45 asked for the same standard of evidence that produced F1 (Rust) for the other three adapters: which function in the invoked path reads `_sd_alg`, and whether it validates. Reading the sources turned up **a correction bigger than F1, against our own adapter**. It is reported here first.

## C3-1. Python sd-jwt 0.10.4: the registered native operation never processes Disclosures (classification correction)
Evidence (installed files): sd_jwt/verifier.py (sha256 519605f659dac45dbda9269eebddc085f82ee9ad32d4263a1cb5ca5ccbff3cff) and sd_jwt/common.py (sha256 ba38cf2dba96aadca54b4f8491e19783c10f72f7496f6330062bf7d044dc32e1).
- verifier.py lines 20-45: the constructor `SDJWTVerifier(...)`, which is the adapter's registered native operation (A4), does three things. It calls `_parse_sd_jwt`. It calls `_create_hash_mappings` (common.py 89-107: base64url-decode and JSON-parse every Disclosure, hash it, refuse a duplicate hash). It calls `_verify_sd_jwt` (issuer signature). Key Binding runs only with expected_aud/nonce, which A4 does not pass.
- verifier.py lines 47-48 and 124-131: digest matching, Disclosure structure rules and the `_sd_alg` check (`if ... != self.HASH_ALG["name"]: raise ValueError("Invalid hash algorithm")`) all live in `_extract_sd_claims`. That is reached only through `get_verified_payload()`, which the adapter never calls.
So, for the invoked path, the mapping's AVAILABLE set for python-sd-jwt was wrong in the same way as F1. DISCLOSURE_DIGEST, DISCLOSURE_STRUCTURE and SD_ALG are **not exercised**. Only DISCLOSURE_PARSE, ISSUER_SIGNATURE and ISSUER_ALG_NONE are. The library does have these checks; our adapter did not call the function that runs them.

| Python sd-jwt 0.10.4, v2.3 | recorded (signed) | corrected |
|---|---|---|
| CF2-D01, D02, D04, D06, D07, H01 (REJECT expected) | ACCEPT (graded, mismatch) | NOT_SUPPORTED (checks in get_verified_payload, not called) |
| CF2-D03, D05, H02 (ACCEPT expected) | ACCEPT (graded, match) | NOT_SUPPORTED (same reason) |
| CF2-J01 | REJECT (match) | REJECT (match): ISSUER_ALG_NONE is exercised by _verify_sd_jwt |
| totals | graded 10, matching 4, not supported 2 | graded 1, matching 1, not supported 11 |

**What was said before and is withdrawn:** "the Python library ACCEPTED six cases registered REJECT". That sentence appears in RESULTS.md, in amendment 1's wording section and in amendment 2's blanket-rejection note. It describes our adapter's call, not the library's checks. It is withdrawn. Every use of the Python figures must use the corrected row above. The original observations stay signed and unchanged as evidence of what the adapter did. A future run that calls `get_verified_payload()` would be a NEW registered adapter (python-sd-jwt get-verified-payload), declared before its run.

## C3-2. Source citations for SD_ALG (and the structure checks) on the two JS adapters
- @sd-jwt/core 0.25.1 (dist/index.mjs sha256 2b359bbdcaa484e36359034ed2ff8ae7ba9b9ac599a06b485a052496b129796f): `getSdAlgAndPayload` lines 337-345 refuses a non-string `_sd_alg`, a value outside IANA_HASH_ALGORITHMS, and a value outside the allowed list (`SdJwtError`). Line 274 refuses a nested `_sd_alg`. Lines 91-102 refuse a Disclosure that is not 2 or 3 elements and the reserved claim names `_sd` and `...`. Line 265 refuses unreferenced Disclosures. **SD_ALG and DISCLOSURE_STRUCTURE are performed by the invoked path. AVAILABLE is confirmed by source.**
- @sd-jwt/core 0.19.0 (core dist sha256 307c93aec596932c60e58d1c9716a008b76d39eb00d664dc029c7b154d700dc2; @sd-jwt/decode dist sha256 338ddbd3eca71e9b34f99276b0bd7c173cf7aad7477f97515b183a949ab0fc92): `getSDAlgAndPayload` (decode lines 204-210) does no validation. A non-string value becomes "sha-256", and any string is handed to the caller-supplied hasher (core lines 420-423, 811-812). **The library delegates `_sd_alg` to the caller's hasher and performs no check of its own.** Under the A6 rule the check stays AVAILABLE (only the verification step is needed), and the library does not perform it. CF2-H01 stays INCONCLUSIVE, as recorded: node:crypto threw, not the library. CF2-H02 stays graded, but see C3-3.
- Rust (amendment 1, F1): confirmed by source; unchanged.

## C3-3. H01/H02 pairing (45): an annotation next to the frozen scores, not a rescore
CF2-H02 (ACCEPT expected) is also what a library that ignores `_sd_alg` produces. So H02 shows discrimination only when it is read together with CF2-H01 (REJECT expected):
- @sd-jwt/core 0.25.1: H01 REJECT, H02 ACCEPT. **Discriminates**, and the source confirms the check.
- @sd-jwt/core 0.19.0: H01 ERROR, H02 ACCEPT. **No discrimination shown.** The source shows no library check.
- Python 0.10.4: both NOT_SUPPORTED after C3-1.
- a Rust SD-JWT library (held for disclosure): both NOT_SUPPORTED after F1.
The frozen scores are not changed by this. The annotation is in ANNOTATIONS-2.json.

## C3-4. Rule for every mapping from now on (registered here; applies to mapping v3 and to LF3 before its first run)
1. **Source citation per capability.** Every AVAILABLE entry in a case-check mapping names the function in the invoked path that performs the check, with file, line range and file SHA-256. If no citation is given, the entry is UNAVAILABLE.
2. **Pairing.** A case registered ACCEPT whose outcome a library would also produce by ignoring the field under test gets no standalone credit. It is reported only together with its registered REJECT partner, as one pair (discriminates / does not discriminate / not shown). Pairs are fixed in the mapping before the run.
Two mapping errors (Rust F1 and Python C3-1) were found by opening the source after the mapping was frozen. That is why rule 1 exists.

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `2654c4c1b0b75b5d8ade535c07c4051100dc578b4fa1a46b3e2ecfa482a6a3af`. No receipt or evidence file is altered.
