> **Publication derivative of a withheld corpus artifact** (local environment identifiers removed); not byte-identical to the original. The original's size and SHA-256 commitment are listed in `packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`. Certain original corpus artifacts are withheld because they contain local environment identifiers. Their original cryptographic commitments are preserved; public reproduction of the affected cases is currently limited.

# CF17-X5C-P1: issuer x5c and key-type profile for BBP-SDJWTVC-X5C-CORPUS-v1 (REGISTERED before any input; scope item 9)

Copyright Black Box Protocol. This profile governs a new corpus. The corpus is built for the EUDI Verifier endpoint REST API (eudi-srv-web-verifier-endpoint-23220-4-kt v0.9.2, commit a04c0ee8), and is usable by any SD-JWT VC verifier.
- **Nothing is generated before this profile and EXPECTATIONS.json are committed.**
- **Results are not final until the Chair ratifies them.**

## Sources (pinned, <local specification folder>\ietf)
| Source | sha256 | Used |
|---|---|---|
| draft-ietf-oauth-sd-jwt-vc-27 | 796be1b4…ab8a | 2.5 lines 1098-1113 (Inline X.509: end-entity key, chain to a trust anchor permitted by policy); 1142-1145 (MUST reject when the key cannot be validated) |
| RFC 7515 | ecbf8467…2e40 | 4.1.6 (x5c: base64 DER; the certificate holding the key MUST be first; each following one certifies the previous one; MUST reject if the chain does not validate) |
| RFC 5280 | a2f26281…345d | 6.1.3 (a)(1)-(2) (signature and validity), 6.1.4 (k) (basicConstraints cA TRUE for every intermediate) |
| RFC 7518 | 9a9ae524…b1fc | 3.4 (ES256 = P-256 with SHA-256, ES384 = P-384 with SHA-384) |

## The verifier (the profile)
- **Input:** an SD-JWT VC presentation, compact form, with a KB-JWT.
- **Issuer key:** only by the Inline X.509 mechanism (x5c in the issuer-signed JWT's protected header).
- **Trust anchor:** a single registered one, the TEST root CA. It is supplied out of band (EUDI: the `issuer_chain` form field).
- **Key type (policy rows, not spec-mandated):** the issuer key MUST be EC P-256 and alg ES256. These are XK-05, XK-06 and XK-12. An outcome on them is a disagreement with this profile, never a defect.
- **KB-JWT:** typ kb+jwt, ES256, nonce = context nonce, aud = context aud, sd_hash over the presentation.

## Holder binding is made at run time (registered)
- **Why.** The EUDI endpoint checks the KB-JWT iat against its own clock (ChallengePredicate issuedAt = Clock.System, skew 5 s, SdJwtVcValidator.kt 207-213). That clock cannot be injected without changing the build.
- **What the corpus freezes:** the issuer-signed JWT and the Disclosures (the object under test), plus the holder **TEST private key**. That key is labelled TEST material, made fresh for this corpus and not a secret.
- **What the adapter does at run time:** it signs the KB-JWT with iat = the host time. Both sides read the same host clock, so no case depends on the clock difference.
- The KB-JWT is adapter-performed. It is printed with every figure and never credited to the library.

## Host clock (the LF7 F1 lesson)
- **Issuer-JWT times:** iat 2026-06-01T00:00:00Z, exp 2028-01-01T00:00:00Z.
- **Certificates:** valid 2026-01-01 to 2028-01-01, except the leaves of XK-03 (notAfter 2026-03-01) and XK-04 (notBefore 2027-12-01).
- **Every outcome is invariant for a host time in [2026-06-01T00:00:00Z, 2027-12-01T00:00:00Z).** The runner records every case as ERROR (HOST_CLOCK_OUTSIDE_INVARIANCE_WINDOW) outside it.
- **Controlled by invariance, not injection.**

## Corpus-authoring rules
1. **Fixture-validity check** on the controls (node:crypto: chain, validity at 2026-11-29 and at both window ends, signature, digests).
2. **Independent cross-check** (Python cryptography): each REJECT fails exactly its registered check, and the controls fail none.
3. **R4-3 schema control:** N/A (no machine-readable schema for SD-JWT VC issuer JWTs in the pinned draft).
4. **Satisfiability:** every check is decidable from the case bytes, the trust anchor and the context.
