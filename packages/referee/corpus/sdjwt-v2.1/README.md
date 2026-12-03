# BBP-SDJWT-CORPUS-v2.1

Copyright Black Box Protocol. A hash-frozen SD-JWT VC test corpus. It adds a positive control for CF2-V01 of corpus v2, and splits V01 into single-condition cases. Adapters read it only through `loadFrozenCorpus()` from `@blackbox/referee/corpus`, with the pinned roots.

## Contents
- **v2, unchanged:** corpus v2 (`../sdjwt-v2`) keeps its bytes, its 12 expectations and profile CF2-P1. It is pinned by hash in `V2-PIN.json`.
- **New: 3 cases** (class `SDJWT-VC-PROFILE`):

| Case | Role | Expected | Source |
|---|---|---|---|
| CF2-V02 | positive control: `dc+sd-jwt` with `vct`; Issuer key from JWT VC Issuer Metadata, selected by `kid` | ACCEPT | draft-ietf-oauth-sd-jwt-vc-26 Sections 2.4 and 2.5 |
| CF2-V03 | the control without `vct` (one mutation) | REJECT | draft-ietf-oauth-sd-jwt-vc-26 Section 2.2.2.3 (format requirement, flagged) |
| CF2-V04 | the control signed by a key that is not in the Issuer Metadata (one mutation) | REJECT | draft-ietf-oauth-sd-jwt-vc-26 Section 2.5, final paragraph |

- **Other files:**
  - `issuer-metadata.json`: the offline stand-in for the HTTPS retrieval of the Issuer Metadata.
  - `keys.public.json`: the public halves of the ephemeral test keys (metadata key, out-of-band key, holder key). The private halves were never stored.
  - `context.json`: the issuer, audience, nonce, `vct` and reference time used to build the inputs.

## Expected results and profile CF2-P2
- **Written first:** `EXPECTATIONS.json` and profile CF2-P2 were written and hashed **before** the inputs were generated (`3c83f805…2565`), then copied here byte for byte.
- **Parameter classes:** every CF2-P2 parameter is classed SPEC-NORMATIVE or TEST-PROFILE POLICY, with a reason.
  - The KB-JWT `iat` window (300 s) is TEST-PROFILE POLICY, set before the inputs existed.
  - Permitting only JWT VC Issuer Metadata is TEST-PROFILE POLICY, because Section 2.5 lets other specifications define more mechanisms.
- **Review:** independent review is still required before any library is graded.

## Freeze
Made with `tools/cf-freeze.ts` only (`MANIFEST.tsv`, `ROOT-SHA256.txt`). The version history of every SD-JWT corpus freeze is in `../VERSIONS.md`.
