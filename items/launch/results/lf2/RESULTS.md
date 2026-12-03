# LF2 results: four SD-JWT libraries on BBP-SDJWT-CORPUS-v2.3 and v2.1 (TEST receipts)

Copyright Black Box Protocol. These are the first corpus runs under items/launch/LF2-PROCESS-ADAPTERS-PREREG.md (amendments A1 to A8). The Chair said AGREE on 22e653f and 45 said AGREE on 0070a5f. Each run directory holds controls.json, provenance.json, summary.json, evidence.json, adapter-lines.json, raw/ (stdout and stderr per case) and receipt.cbor. Each receipt is signed with the labelled TEST key, not the Owner's results key, and was re-verified at the end of its run (recheckValid true for all eight).

**Scope, on every number below:** EdDSA holder keys and KB-JWTs only. The corpora were written by Black Box, and no third-party corpus has been run. A matching REJECT shows that the library rejected, not that it rejected for the registered reason. A Python REJECT is weaker evidence than a typed JS exception. @sd-jwt/core 0.19.0 is a known-vulnerable version (GHSA-f9j6-8p6x-r9j6) and is never a reference. ERROR means INCONCLUSIVE and is neither pass nor fail. NOT_SUPPORTED means the adapter's configuration does not exercise a check the case needs, so the case is not graded.

## v2.3

| adapter | runStatus | inconclusive | not supported | graded | graded = expectation |
|---|---|---|---|---|---|
| sd-jwt-js (@sd-jwt/core@0.19.0) | INCOMPLETE | 1 ['CF2-H01'] | 1 | 10 | 6 |
| sd-jwt-js-latest (@sd-jwt/core@0.25.1) | COMPLETE | 0  | 1 | 11 | 11 |
| python-sd-jwt (sd-jwt@0.10.4) | COMPLETE | 0  | 2 | 10 | 4 |
| a Rust SD-JWT library (held for disclosure) | COMPLETE | 0  | 3 | 9 | 7 |

| case | expected | sd-jwt-js | sd-jwt-js-latest | python-sd-jwt | a Rust SD-JWT library (held for disclosure) |
|---|---|---|---|---|---|
| CF2-D01 | REJECT | ACCEPT | REJECT | ACCEPT | REJECT |
| CF2-D02 | REJECT | ACCEPT | REJECT | ACCEPT | ACCEPT |
| CF2-D03 | ACCEPT | ACCEPT | ACCEPT | ACCEPT | ACCEPT |
| CF2-D04 | REJECT | ACCEPT | REJECT | ACCEPT | REJECT |
| CF2-D05 | ACCEPT | ACCEPT | ACCEPT | ACCEPT | ACCEPT |
| CF2-D06 | REJECT | REJECT | REJECT | ACCEPT | REJECT |
| CF2-D07 | REJECT | ACCEPT | REJECT | ACCEPT | REJECT |
| CF2-H01 | REJECT | ERROR (native ERROR, NORM-PROC-1.5a) | REJECT | ACCEPT | ACCEPT |
| CF2-H02 | ACCEPT | ACCEPT | ACCEPT | ACCEPT | ACCEPT |
| CF2-J01 | REJECT | REJECT | REJECT | REJECT | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) |
| CF2-K01 | REJECT | REJECT | REJECT | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) | NOT_SUPPORTED (native REJECT, NORM-PROC-1.4a) |
| CF2-V01 | REJECT | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) |

## v2.1

| adapter | runStatus | inconclusive | not supported | graded | graded = expectation |
|---|---|---|---|---|---|
| sd-jwt-js (@sd-jwt/core@0.19.0) | INCOMPLETE | 3 ['CF2-V02', 'CF2-V03', 'CF2-V04'] | 0 | 0 | 0 |
| sd-jwt-js-latest (@sd-jwt/core@0.25.1) | INCOMPLETE | 3 ['CF2-V02', 'CF2-V03', 'CF2-V04'] | 0 | 0 | 0 |
| python-sd-jwt (sd-jwt@0.10.4) | INCOMPLETE | 3 ['CF2-V02', 'CF2-V03', 'CF2-V04'] | 0 | 0 | 0 |
| a Rust SD-JWT library (held for disclosure) | COMPLETE | 0  | 3 | 0 | 0 |

| case | expected | sd-jwt-js | sd-jwt-js-latest | python-sd-jwt | a Rust SD-JWT library (held for disclosure) |
|---|---|---|---|---|---|
| CF2-V02 | ACCEPT | ERROR (native REJECT, NORM-PROC-1.5b) | ERROR (native REJECT, NORM-PROC-1.5b) | ERROR (native None, NORM-PROC-1.2) | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) |
| CF2-V03 | REJECT | ERROR (native REJECT, NORM-PROC-1.5b) | ERROR (native REJECT, NORM-PROC-1.5b) | ERROR (native None, NORM-PROC-1.2) | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) |
| CF2-V04 | REJECT | ERROR (native REJECT, NORM-PROC-1.5b) | ERROR (native REJECT, NORM-PROC-1.5b) | ERROR (native None, NORM-PROC-1.2) | NOT_SUPPORTED (native ACCEPT, NORM-PROC-1.4a) |

## What these runs show (plain)
- **@sd-jwt/core 0.25.1:** on v2.3, every graded case (11 of 11) came out as registered. CF2-V01 is NOT_SUPPORTED because the library is not an SD-JWT VC verifier.
- **@sd-jwt/core 0.19.0:** it ACCEPTED four Disclosure-structure cases registered as REJECT: CF2-D01 (claim name _sd), CF2-D02 (claim name ...), CF2-D04 (Disclosure not a three-element array) and CF2-D07 (claim name already exists). 0.25.1 rejected all four. This is the corpus check asked for in A3 note 3: the corpus separates the GHSA-f9j6-8p6x-r9j6 version from the patched line. We do not claim that these four cases are the advisory's exact defect; they are the cases where the two versions differ. CF2-H01 (unknown _sd_alg) is INCONCLUSIVE. The library passed the unknown algorithm name to the hash function, and a plain `Error: Digest method not supported` came back through the library's stack. The message is not one of the library's own literals, so A3/A5 classify it ERROR. In plain words, 0.19.0 did not refuse the unknown _sd_alg itself.
- **OWF Python sd-jwt 0.10.4:** it ACCEPTED six cases registered as REJECT: CF2-D01, D02, D04, D06, D07 and H01. It rejected CF2-J01 (issuer alg none). CF2-K01 and V01 are NOT_SUPPORTED (A4: no key-binding verification in this configuration).
- **a Rust SD-JWT library (held for disclosure) (LIMITED: parse and disclose only):** it ACCEPTED CF2-D02 (claim name ...) and CF2-H01 (unknown _sd_alg, with a SHA-256 hasher passed in). It rejected D01, D04, D06 and D07. J01, K01 and V01 are NOT_SUPPORTED.
- **v2.1 (SD-JWT VC with issuer metadata):** every verifier adapter is INCONCLUSIVE on all three cases. The corpus has no out-of-band issuer key (the key is to come from JWT VC Issuer Metadata). The JS adapters therefore hit an issuer-side callback fault (rule 5b; the fault is reported under the code HOLDER_KEY_ABSENT, a naming slip: the code is applied to the issuer role too, and the runner treats every issuer-side fault as ERROR). The Python adapter cannot load an issuer key and exits non-zero (rule 2). Rust is NOT_SUPPORTED. None of the four libraries, in these configurations, has an issuer-metadata resolver; v2.1 was 0/3 eligible for every adapter before the run (A6).

Nothing here is a claim about any library beyond these cases, this configuration and these versions.

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `0e8856a012ed0612af01deb01b9d3f397ff3ee8a2b3065a5ede14b3ea39f815c`. No receipt or evidence file is altered.
