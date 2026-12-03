# LF9 results: EUDI Verifier endpoint v0.9.2 utility REST API on BBP-SDJWTVC-X5C-CORPUS-v1 (for ratification; NOT ratified)

Copyright Black Box Protocol. This file completes scope item 9 under LF9-EUDI-VERIFIER-REST-PREREG.md (base + A1).
- **Nothing was re-run.** No mapping or expectation was changed after the run.

## 1. Execution
| Item | Record |
|---|---|
| Corpus | BBP-SDJWTVC-X5C-CORPUS-v1: input ed16cc5e…fce8, freeze eb31816d…8af1, cross-check 15/15 (prereg-xk1, NOT cleared) |
| Arm | eudi-srv-web-verifier-endpoint-23220-4-kt v0.9.2 (a04c0ee8); bootJar f06abf2f…a9f4 (Gradle 9.2.1, --no-daemon); Temurin 17.0.19 |
| Run-1 | CONTROL-FAILED: the vct had no attestation classification. No case was read. Kept |
| Run-2 (A1) | runner at HEAD 6be17bad; controls CTRL-UP, CTRL-OK, CTRL-NO-ANCHOR (recorded) and CTRL-ECHO; 15 cases; the server stopped through its actuator (HTTP 200, exit 0) and was never killed |
| TEST receipt | c3743648…237d, recheck valid |
| Run status | **INCOMPLETE** (2 ERROR) |

## 2. Outcomes (expected / observed [endpoint error code])
| Case | Exp. | Observed | Pair credit |
|---|---|---|---|
| XK-C01, XK-C02 | ACCEPT | ACCEPT | – |
| XK-01, 03, 04, 10, 11, 13 | REJECT | REJECT [IssuerCertificateIsNotTrusted] | yes |
| XK-02 | REJECT | REJECT [ContainsInvalidJwt] | yes |
| XK-08, XK-09 | REJECT | REJECT [UnsupportedVerificationMethod] | yes |
| XK-05 (P-384/ES384, policy row) | REJECT | **ACCEPT** | – |
| XK-06 (RSA-2048/RS256, policy row) | REJECT | **ACCEPT** | – |
| XK-07 (header ES384 on a P-256 key) | REJECT | **ERROR** (5a) [UnexpectedError] | – |
| XK-12 (Ed25519/EdDSA, policy row) | REJECT | **ERROR** (5a) [UnexpectedError] | – |

**Accounting:**
- graded 13, matching 11, pair-credited REJECTs 9;
- policy-row disagreements 2 (XK-05, XK-06);
- ERROR 2 (XK-07, XK-12);
- NOT_SUPPORTED 0, NOT_EXECUTABLE 0.

## 3. Findings (reported under the grading rules, not reclassified)
- **LF9-F1, XK-07 and XK-12 are ERROR, not REJECT.**
  - The endpoint returned HTTP 400 with the single code `UnexpectedError`. The descriptions were:
    - XK-07: "an unexpected error occurred: Unsupported JWS algorithm ES384, must be ES256";
    - XK-12: "an unexpected error occurred: Unsupported public key algorithm: EdDSA".
  - LF9 section 2 registered UnexpectedError as not a rejection class (it is SdJwtVcValidationErrorCode.UnexpectedError, the catch-all of SdJwtVcValidator.kt 89-93). So NORM-PROC-9 rule 2 applies.
  - **The messages read like deliberate refusals, but the classification is not widened after the run.** A future run needs a prospective registration of these code/message pairs.
- **LF9-F2, an algorithm allow-list is not applied consistently.**
  - XK-05 (ES384 with a P-384 leaf) was ACCEPTed. XK-07 (ES384 with a P-256 leaf) was refused with "must be ES256".
  - This is consistent with an ES256-only rule applied on the key-type path for P-256 keys, not with an ES256-only rule for every algorithm.
  - XK-06 (RS256) was also ACCEPTed.
  - These are policy rows: a disagreement with Black Box's profile CF17-X5C-P1, never a defect claim. The mechanism is NOT SHOWN.
- **LF9-F3, default trust (SHOWN by CTRL-NO-ANCHOR).**
  - XK-C01 without the `issuer_chain` field is **ACCEPTed** under the default configuration. With no Trust Validator Service configured, the endpoint trusts all attestation issuers (VerifierContext.kt 227-230, "Trusting all Attestation Issuers").
  - So in this configuration the request's `issuer_chain` field is what governs trust. A deployment that omits both the field and a trust validator accepts any x5c chain.
  - This is a configuration observation about the default, not a defect claim.
- **LF9-F4, error codes are corroboration only.** All the chain cases share IssuerCertificateIsNotTrusted, so the run does not show which chain rule rejected each case.

## 4. Scope
- One service at one version in one configuration, through the utility API only (not the OpenID4VP transaction flow).
- The KB-JWT is adapter-made at run time and never credited.
- The corpus is by Black Box, with TEST PKI. TEST receipt; debts R1-R4.
- Results are not final until the Chair ratifies them.
