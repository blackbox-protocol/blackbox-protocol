> **Publication derivative of a withheld corpus artifact** (local environment identifiers removed); not byte-identical to the original. The original's size and SHA-256 commitment are listed in `packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`. Certain original corpus artifacts are withheld because they contain local environment identifiers. Their original cryptographic commitments are preserved; public reproduction of the affected cases is currently limited.

# CF11-RPA-P1: Wallet-side check of a legal-person RP access certificate (registered before inputs)

Copyright Black Box Protocol.
- **Sources:**
  - ETSI TS 119 411-8 V1.1.1: 116,429 bytes, sha256 2bbfffec…5fe3, local <local specification folder>\ts119411-8\.
  - ARF Annex 2.02 RPA_02.
- **The Wallet accepts the certificate only if all of these hold:**
  1. it chains to the single registered TEST Access CA and is valid at 2026-06-01T00:00:00Z;
  2. certificatePolicies is present, with at least one policy OID and a cpsURI qualifier;
  3. the subject carries organizationIdentifier;
  4. subjectAltName carries at least one of uniformResourceIdentifier, otherName id-at-telephoneNumber (2.5.4.20) or rfc822Name.
- **Checks:** each is a "shall" in TS 119 411-8 §6.6.1 for legal persons (GEN-6.6.1-03, -05, -06, -07), so there are no profile-policy rows.
- **Corpus-authoring rules:**
  1. **Schema control:** RPA-C01 and RPA-C02 are parsed and validated at generation with node:crypto X509Certificate.
  2. **Satisfiability pre-check:** an independent Python cross-check (cryptography x509) confirms that each REJECT fails exactly its check.
  3. **No alg-none case.**
- **Keys:** OpenSSL P-256 TEST keys, written only under <local build folder>\_to_delete\.
