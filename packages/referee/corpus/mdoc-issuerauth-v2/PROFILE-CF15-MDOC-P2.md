# CF15-MDOC-P2: mdoc issuer data authentication with ISO Annex B certificates (REGISTERED before any input; Owner order 2 (b))

Copyright Black Box Protocol. CF15-MDOC-P2 is CF15-MDOC-P1 (items/launch/prereg-mdoc1) with **one change**: every TEST certificate carries the extension set of ISO/IEC 18013-5:2021 Annex B.
- **Source:** the pinned public ISO PDF, sha256 ab54775f…2982.
- **ANSI:** PENDING. Binding: "Normative expectations derived from the pinned public ISO PDF; equivalence with the ANSI IBR copy has not been independently confirmed."

**Why.** LF8 isomdl (results/lf8/isomdl) refused every case at x5chain validation:
- the DS had a critical basicConstraints;
- it had no EKU 1.0.18013.5.1.2, no CRL distribution points and no IssuerAltName.

isomdl's REJECTs were therefore confounded. BBP-MDOC-ISSUERAUTH-CORPUS-v1 stays frozen and unchanged.

**Certificate profiles (as read from Annex B Tables B.2 IACA and B.4 document signer, and from isomdl 0.2.0's validators):**

| Certificate | Extensions |
|---|---|
| IACA (TEST root, and the unregistered TEST CA of MD-01) | basicConstraints **critical** CA TRUE, pathLen 0; keyUsage critical keyCertSign + cRLSign; subjectKeyIdentifier (SHA-1 of the subjectPublicKey); issuerAltName URI; cRLDistributionPoints fullName URI (no reasons, no cRLIssuer) |
| Document signer (all DS) | **no basicConstraints**; keyUsage critical digitalSignature; extendedKeyUsage critical 1.0.18013.5.1.2; subjectKeyIdentifier; authorityKeyIdentifier keyid; issuerAltName URI; cRLDistributionPoints fullName URI |

**Unchanged:**
- the 13 cases MD-C01 to C03 and MD-01 to MD-10;
- the checks, dependency rule and context (currentTimestamp 2026-06-01T00:00:00Z, expectedDocType);
- validity 2026-01-01 to 2028-01-01;
- every case variation (other CA, ZY country, signature flip, value tamper, docType, validity, signed date, no x5chain, state).

**Corpus-authoring rules:**
- fixture-validity check on the controls, plus an Annex B extension check on every certificate (node:crypto + OpenSSL text);
- independent cross-check: mdoc1-crosscheck.py unchanged, plus an independent Annex B extension check in Python (mdoc2-annexb-check.py);
- R4-3 schema control: N/A.

**Re-run:** only the isomdl arm is re-run (LF8 Amendment A1). The other arms keep their v1 results.
