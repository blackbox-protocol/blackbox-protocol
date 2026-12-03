# CF10-PID-P1: Relying Party PID-shape profile for BBP-PID-SDJWTVC-CORPUS-v1 (registered before inputs)

Copyright Black Box Protocol.
- **Sources (pinned):** PID Rulebook (catalog 36f8adcf, sha256 6251416f…2c04); ARF Annex 2.02 (f5789a77, sha256 9c540483…41ce).
- **Pipeline:** the issuer signature is valid (ES256, key in context.json), and the presentation carries no KB-JWT, out of scope. The RP then checks the **disclosed payload** (issuer-signed claims plus all disclosures) for:
  - vct in the `urn:eudi:pid:` namespace;
  - presence and encoding of family_name, given_name, birthdate (YYYY-MM-DD), place_of_birth (with at least one of country, region or locality), nationalities (array of strings), issuing_authority and issuing_country;
  - sex, if present, being a number.
- **Policy row:** PID-13 (PID_21 binds the PID Provider; rejecting a plain claim is this profile's policy).
- **Corpus-authoring rules:**
  1. **Schema control:** PID-C01 and PID-C02 are re-checked at generation (issuer signature, digests, every rule above).
  2. **Satisfiability pre-check:** an independent Python cross-check confirms that each REJECT fails exactly its registered check.
  3. **No alg-none case.**
- **Keys:** a fresh in-memory P-256 TEST key; only the public JWK appears.
