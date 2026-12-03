# Corpus-authoring rules (standing)

Copyright Black Box Protocol. Standing rules for every new corpus, applied before inputs are generated. The authoritative text of rules 1 and 2 is wherever the reviewers recorded them; this file lists them side by side so rule 3 sits next to them. No earlier rules file was found in this clone; the locations below are the ones where these lessons are recorded here.

1. **Schema control.** The positive control is validated against the pinned schema at generation, and again by the construction test. Lesson: BBP-LOTE-PID-CORPUS-v1, whose control failed the pinned ETSI schema (VERSIONS.md; v2 SCHEMA-CHECK.json).
2. **Satisfiability pre-check.** Before clearance, an independent cross-check confirms that each negative case fails exactly its registered check and the controls fail none. Lesson: TSL-CWT build 1 (prereg-tsl2/BUILD-NOTE.md).
3. **An `alg: none` case tests structural parsing, never algorithm handling** (45, standing rule; LF6-REV1).
   - Many parsers refuse the empty signature segment of an alg-none compact JWS before any algorithm rule is reached (LF6 P-01: `zCompactJwt`, jose 468-476).
   - **For any v2 corpus, the algorithm-check case is an unknown or unregistered alg with a structurally valid signature,** for example a made-up name or "None".
   - **Existing cases this rule names (not changed; frozen):** BBP-SDJWT-CORPUS-v2.3 CF2-J01 (ISSUER_ALG_NONE) and BBP-OID4VCI-PROOF-CORPUS-v1 P-01. Both are read as structural (LF6 erratum to R1; LF7 R4).

## Rule (Chair and 45, 1 Dec 2026): a pinned registration is never edited
- **Never edited:** once a run script, a receipt or a record pins a registration file by hash, that file is never edited again, not even by appending.
- **Where changes go:** corrections, errata and later amendments go into separate, explicitly named files, such as `<REGISTRATION>-ERRATUM-<n>.md` or `<REGISTRATION>-AMENDMENT-<id>.md`. Each new file names the registration it amends. A new pin for a new run names the new file.
- **Why:** LF2 and LF6 had text appended after their pins. Their run scripts could then no longer start, and the files no longer matched the hashes their runs recorded (`PIN-RESTORE-1DEC.md`).

## Rule (45, 1 Dec 2026): every recorded cause cites its source line, or is CAUSE_UNESTABLISHED
See `items/launch/results/lf2/C3-4-EXTENSION-1.md` (extends C3-4 rule 1).
