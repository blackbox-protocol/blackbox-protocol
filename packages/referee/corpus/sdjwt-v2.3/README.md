# BBP-SDJWT-CORPUS-v2.3

Copyright Black Box Protocol. A hash-frozen SD-JWT test corpus. It reissues the 12 cases of corpus v2.2 with fresh ephemeral keys, under profile CF2-P3 with one restricted word reworded (Chair 71). Adapters read it only through `loadFrozenCorpus()` from `@blackbox/referee/corpus`, with the pinned roots.

## Why v2.3 exists
- **Claim language:** the v2.2 profile file had one restricted word in the `trustedIssuer` reason. v2.3 rewords that word. Every value, the profile id and the file name are unchanged (test CF23-02). The profile's `appliesTo` and provenance texts still name v2.2; they are copied unchanged.
- **Slip in v2.2:** the v2.2 `supersedes.reason` said that each REJECT case would gain "a second" ground. `EXPECTATIONS.json` field `corrections` records the corrected text (Chair 69, B2).
- **Multi-ground cases:** after the V22-CLOSE review, CF2-D01, CF2-J01 and CF2-V01 are labelled OVERDETERMINED. Each has a declared primary ground (its registered section) and lists its other grounds. Every other case is labelled SINGLE-GROUND or NO-GROUND (ACCEPT).

## Inputs
- **Unchanged from v2.2:** the case designs, expected results and primary sections, along with the salts, claims, headers, Disclosures and `context.json` (including the KB-JWT `iat`).
- **Changed:** only the ephemeral issuer and holder keys, so `cnf.jwk`, the signatures and `sd_hash` differ. Test CF23-04 checks this case by case.

## Per-case record
Each `CORPUS.json` case row records:
- the applicability class;
- the profile family (RFC 9901 core, or SD-JWT VC draft-26 for the one SDJWT-VC-PROFILE case);
- the profile identity (id, file, SHA-256);
- the specification edition and section;
- the attribution label.

`MANIFEST.tsv` keeps its fixed format.

## Order of work
1. `PROFILE-CF2-P3.json` was reworded and hashed first.
2. `EXPECTATIONS.json` was written and hashed second.
3. `tools/cf23-generate.ts` checked both hashes, ran once and copied both files in byte for byte.
4. The corpus was frozen with `tools/cf-freeze.ts` only.

Grading clearance is recorded in `../VERSIONS.md`, not in this folder. Independent review is required before any library is graded. The version history of every SD-JWT corpus freeze is in `../VERSIONS.md`.
