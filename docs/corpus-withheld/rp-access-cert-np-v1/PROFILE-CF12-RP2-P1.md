> **Publication derivative of a withheld corpus artifact** (local environment identifiers removed); not byte-identical to the original. The original's size and SHA-256 commitment are listed in `packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`. Certain original corpus artifacts are withheld because they contain local environment identifiers. Their original cryptographic commitments are preserved; public reproduction of the affected cases is currently limited.

# CF12-RP2-P1: one profile for three corpora (WRPRC, WRP identifiers, natural-person access certificates); registered before inputs

Copyright Black Box Protocol.
- **Sources:** SOURCES.json.
  - ETSI TS 119 475 V1.2.1: sha256 77bf8e71…e55f.
  - ETSI TS 119 411-8 V1.1.1.
  - ETSI TS 119 182-1 V1.2.1: the clauses used were checked in SPEC-CHECK-1.
- **Checks:** every check is a "shall" in the cited clauses. There are no profile-policy rows.
- **WRPRC checks:**
  - ES256 only (the TEST profile);
  - x5c holds the provider leaf only, with the anchor registered out of band;
  - the registry-provided fields of GEN-5.2.4-01 are not graded one by one, because which fields a registry provides is outside the token. Only the explicit shall-fields are graded.
- **Corpus-authoring rules:**
  1. **Schema control:** every positive control is re-verified at generation.
  2. **Satisfiability pre-check:** an independent Python cross-check confirms that each REJECT fails exactly its check.
  3. **No alg-none case.**
- **Keys:** OpenSSL P-256 TEST keys under <local build folder>\_to_delete\ only.
