> **Publication derivative of a withheld corpus artifact** (local environment identifiers removed); not byte-identical to the original. The original's size and SHA-256 commitment are listed in `packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`. Certain original corpus artifacts are withheld because they contain local environment identifiers. Their original cryptographic commitments are preserved; public reproduction of the affected cases is currently limited.

# CF15-MDOC-P1: mdoc reader issuer data authentication (registered before inputs)

Copyright Black Box Protocol. Chair #13 ruling (B), PARTLY: clear to develop the source-supported corpus. Sources: SOURCES.json.

## Input
- One mdoc credential, presented as the CBOR IssuerSigned structure (ISO/IEC 18013-5 8.3.2.1.2.2), base64url-encoded as in OpenID4VCI 1.0 Appendix A (line 2249).
- Context: the expected DocType "org.iso.18013.5.1.mDL" and the current timestamp 2026-06-01T00:00:00Z.

## What the reader checks: exactly ISO/IEC 18013-5 9.3.1 steps 1-5
1. **Step 1, certificate validation (9.3.3).** The x5chain document-signer certificate is validated against the configured TEST IACA:
   - RFC 5280 6.1 basic path validation, limited to direct issuance by the anchor (signature and issuer-name linkage), with validity at the current timestamp;
   - the IACA countryName equals the DS countryName;
   - the stateOrProvinceName values are equal when present in both.
2. **Step 2.** The IssuerAuth COSE_Sign1 signature verifies under the DS key (Sig_structure "Signature1", external_aad empty; 9.1.2.4).
3. **Step 3.** For every returned IssuerSignedItem, the digest under the MSO digestAlgorithm over IssuerSignedItemBytes (9.1.2.5) equals the MSO valueDigests entry for its namespace and digestID.
4. **Step 4.** The MSO docType equals the expected DocType.
5. **Step 5.** Three conditions, with inclusive boundaries ("equal or later"):
   - "signed" is within the DS certificate validity;
   - current is at or after validFrom;
   - validUntil is at or after current.

## Fixtures
- ES256 (P-256) document signer, SHA-256 digests, MSO version "1.0".
- One namespace "org.iso.18013.5.1"; each item has a 16-byte random.
- Certificates valid 2026-01-01 to 2028-01-01. countryName ZZ (a user-assigned code); stateOrProvinceName "TEST-ST" where used.

## What gets no case
- **Profile-policy rows:** none. Every REJECT is a step of 9.3.1 or 9.3.3.
- **Issuer-side "shall"s with no reader action stated in the text:**
  - digestAlgorithm outside Table 21;
  - alg outside the 9.1.2.4 list;
  - validFrom before signed;
  - MSO version;
  - extra protected header elements;
  - random shorter than 16 bytes;
  - DigestID at or above 2^31;
  - duplicate elementIdentifier.

## Not covered
- mdoc (device) authentication (9.1.3; SessionTranscript);
- reader authentication;
- revocation (9.3.3 requires access to revocation information; it is offline here);
- multi-level paths and path constraints;
- the JWS procedure (9.3.2);
- ISO/IEC 18013-7, which is BLOCKED.

## Corpus-authoring rules
- A fixture-validity check at generation on every control.
- An independent Python cross-check (cbor2 + cryptography): each REJECT fails exactly its step.
- No alg-none case.

## Addendum (before the corpus is generated; after a scratch trial outside the repository)
**Check dependency rule, as in the RPA-04 precedent:**
- If X5CHAIN_PRESENT fails, the certificate-dependent checks are not evaluated: CERT_PATH, IACA_COUNTRY, IACA_STATE, ISSUERAUTH_SIGNATURE, SIGNED_IN_CERT_VALIDITY. There is no certificate to evaluate them against.
- If CERT_PATH fails, IACA_COUNTRY and IACA_STATE are not evaluated. 9.3.3 applies them to certificates issued by the IACA.

**Consequences:**
- MD-09 is a parent-structure failure. It does not isolate any certificate check.
- MD-01 does not exercise the country or state rules.

**Tools** (committed with this addendum):
- generator packages/referee/tools/mdoc1-generate.mjs;
- cross-check packages/referee/tools/mdoc1-crosscheck.py, in venv <local build folder>/eu-launch/mdoc1-venv. The wheels are pinned in <local build folder>/eu-launch/mdoc1-wheels/SHA256SUMS.txt: cbor2 5.6.5 3038523b..d468, cryptography 48.0.0 5b012212..21d7, cffi 2.0.0 203a48d1..ab25, pycparser 2.22 c3702b6d..cfcc.

**Scratch trial** (<local build folder>/rec-cwt-1/_to_delete/mdoc1-trial-*, not a corpus): fixture-validity ok; cross-check 13/13. It is recorded for transparency only; the registered corpus is generated afresh.
