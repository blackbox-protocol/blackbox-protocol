# LF2 results, amendment 4 (45's review of amendment 3; reconciled with the Chair's LF3 condition)

Copyright Black Box Protocol. Observations, receipts and earlier amendments are unchanged. This file fixes the rules that amendment 3 started, so that both reviewers' points hold at once.

## R4-1. One rule for "available", and one for pairs (these replace C3-4's wording)
- **Available (responsible-function rule):** a capability is AVAILABLE when a function in the invoked path is responsible for it, cited by file, line and file SHA-256. Whether that function enforces the check correctly is what gets graded. It is UNAVAILABLE when no invoked function is responsible: the check lives in an operation that is not called (the Rust library's presentation-building operation, Python `get_verified_payload`), or the function has no input for it. The Chair needs this rule: a library's own shape validator that accepts what the spec forbids must be graded, not excused. This is LF3 amendment A2.
- **Pairs (45):** the ACCEPT member of a registered pair gets credit only when the pair discriminates (ACCEPT member ACCEPT and REJECT member REJECT, both graded). If either member is ineligible, inconclusive or not graded, **neither member gets credit**, and the pair is reported as "not shown". A library that reads a field and does nothing with it therefore cannot earn credit for "accepting a valid one".
- Together these give the result 45 asked for on @sd-jwt/core 0.19.0 without saying its `_sd_alg` handling is unavailable. `getSDAlgAndPayload` is responsible, and it reads `_sd_alg` and passes it to the caller's hasher with no validation (annotated). CF2-H01 is INCONCLUSIVE, so the H01/H02 pair is "not shown", so CF2-H02 earns no credit.

## R4-2. Reported figures under R4-1 (signed observations unchanged)
VERIFIER block (Black Box's own EdDSA-only corpus v2.3; a matching REJECT is not shown to be for the registered reason; the ACCEPT member of a pair counts only if the pair discriminates):
- @sd-jwt/core 0.25.1: 9 graded cases matched of 9 outside the pair, and the H01/H02 pair discriminates (reported as a pair, not as two matches). V01 not supported.
- @sd-jwt/core 0.19.0 (known-vulnerable, never a reference): 5 graded cases matched of 9 outside the pair. The H01/H02 pair is not shown (H01 inconclusive: node:crypto threw; the library reads `_sd_alg` and does not validate it). V01 not supported.
- Python sd-jwt 0.10.4: 1 graded case, matched (CF2-J01, issuer alg none). **The blanket-rejection control is void for Python.** CF2-D03, D05 and H02 are not supported (amendment 3), so no graded ACCEPT stands beside its one REJECT, and nothing in this run rules out that it rejects everything. That sentence goes wherever the Python figure appears.
LIMITED block (not comparable with the block above; not a ranking):
- a Rust SD-JWT library (held for disclosure), parse-and-disclose only: 6 graded cases matched of 7. It refused claim name `_sd` (D01) and accepted `...` (D02). Signature and `_sd_alg` checking are not exercised.

## R4-3. Standing control for every corpus that has a schema (45 point 5)
Before a corpus is frozen, every input is validated against the specification's own pinned schema. Every case must pass, except the cases registered as deliberate schema violations, and the result is written into the frozen corpus. This step caught the LoTE v1 control. It now applies to the LoTE v2 corpus (done: SCHEMA-CHECK.json) and to every corpus that follows (TSL CWT, OpenID4VCI, HAIP, mdoc). Corpora frozen before this rule (KB-v1, TSL-JWT-v1, OID4VP-DCQL-v1) get a recorded schema check before clearance, where a pinned schema exists.

## R4-4. Presentation of thin comparators (45 point 4)
A comparator eligible for only a few cases is not shown in a results table as a fraction. It is reported as a capability finding: what the library validates within the corpus's scope, and what it does on the eligible cases. This applies first to @openid4vc/openid4vp in LF3 (eligible: RESP-01, RESP-02, RESP-17).

Pattern, stated for the launch write-up as 45 suggested: three capability mappings were wrong (Rust `_sd_alg`, Python's whole Disclosure path, and the LoTE v1 control). All three were caught by a control or by reading source, and two of the three had made libraries look worse than they are. Each one is corrected in writing, next to the original.

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `837b4e79e16b80ad6048a3ab85bf7ac37b43ea47d79b10ca03e756e9655dd885`. No receipt or evidence file is altered.
