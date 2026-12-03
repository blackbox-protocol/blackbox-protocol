> **Publication derivative of a withheld corpus artifact** (local environment identifiers removed); not byte-identical to the original. The original's size and SHA-256 commitment are listed in `packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`. Certain original corpus artifacts are withheld because they contain local environment identifiers. Their original cryptographic commitments are preserved; public reproduction of the affected cases is currently limited.

# CF13-EAA-P1: Relying-Party checks for SD-JWT VC QEAA, PuB-EAA and non-qualified EAA (registered before inputs)

Copyright Black Box Protocol. Sources: SOURCES.json.
- **Encoding:** SD-JWT VC only (TS 119 472-1 clause 5), compact serialization, ES256. One selectively disclosable attribute per credential.
- **The RP checks:**
  - the category claim per class;
  - nbf and exp;
  - the status object's members, and for QEAA and PuB-EAA status-or-shortLived;
  - for QEAA and PuB-EAA, the header x5u and x5t#S256, with x5t#S256 equal to SHA-256 of the x5c leaf DER;
  - the issuer signature with the x5c leaf;
  - the leaf chaining directly to the configured anchor for that class;
  - for QEAA and PuB-EAA, the leaf's qcStatements: QcCompliance (0.4.0.1862.1.1) present, and QcType (0.4.0.1862.1.6) esign (.1) or eseal (.2).
- **No profile-policy rows:** every check is a "shall" in TS 119 472-1 or EN 319 412-5, or an ARF RP "SHALL validate" (OIA_13/14/15).
- **TEST material:** the QTSP, public-body and EAA-provider CAs are TEST CAs made with OpenSSL. They are not a real QTSP and are on no trusted list. The qcStatements are TEST statements in EN 319 412-5 syntax.
- **Corpus-authoring rules:**
  1. **Fixture-validity check** at generation on every positive control. R4-3 schema validation is NOT APPLICABLE: no machine-readable schema exists for these SD-JWT VC structures.
  2. **Satisfiability:** an independent Python cross-check confirms that each REJECT fails exactly its check.
  3. **No alg-none case.**
- **Validity windows:** every certificate is valid 2026-01-01 to 2028-01-01. The reference time is 2026-06-01T00:00:00Z. nbf is 2026-05-01 and exp is 2027-05-01.
- **Keys:** OpenSSL P-256 TEST keys under <local build folder>\_to_delete\ only.
