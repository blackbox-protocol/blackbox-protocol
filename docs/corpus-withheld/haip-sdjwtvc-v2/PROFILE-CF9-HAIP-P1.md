> **Publication derivative of a withheld corpus artifact** (local environment identifiers removed); not byte-identical to the original. The original's size and SHA-256 commitment are listed in `packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`. Certain original corpus artifacts are withheld because they contain local environment identifiers. Their original cryptographic commitments are preserved; public reproduction of the affected cases is currently limited.

# CF9-HAIP-P1: verifier profile for BBP-HAIP-SDJWTVC-CORPUS-v1 (registered before inputs)

Copyright Black Box Protocol.
- **Source:** HAIP 1.0, openid/oid4vc-haip at cf7207c9, file sha256 eea03eed…4d2d.
- **The verifier:**
  - accepts an SD-JWT VC presentation in compact serialization only;
  - takes the issuer key only by X.509 resolution from the `x5c` header, chaining to the single registered trust anchor (supplied out of band);
  - requires a KB-JWT whenever the credential has `cnf`, and validates it with nonce = context nonce, aud = context aud and sd_hash;
  - validates ES256 signatures (the HAIP minimum) and SHA-256 digests.
- **Policy rows (not spec-mandated for verifiers):** H-07, H-08, H-09. An outcome on them is a disagreement with this profile, never a defect.
- **Corpus-authoring rules (items/launch/CORPUS-AUTHORING-RULES.md):**
  1. **Schema control:** H-C01 and H-C02 are checked at generation by an independent implementation (node:crypto X.509 chain and signature verification, plus SHA-256 digests). Both must pass every check.
  2. **Satisfiability pre-check:** before freezing, an independent cross-check (a Python script, separate from the generator) confirms that each REJECT case fails exactly its registered check and the controls fail none.
  3. **No alg-none case:** the algorithm-check case would be an unregistered alg with a valid signature. None is registered in v1.
- **Keys:** fresh in-memory P-256 TEST keys. Certificates are made with OpenSSL; any key OpenSSL must read is written only to a temporary directory under <local build folder>\_to_delete\, and that is recorded in the README.
