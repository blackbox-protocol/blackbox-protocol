# W1e v1 SD-JWT corpus, AM1 executions (sequences 5-7): results (RATIFIED by the Chair, 1 Dec 2026)

Copyright Black Box Protocol.
- **Corpus and plans:** W1e-SDJWT-CORPUS-v1, 14 cases. Each run used its own Owner-signed plan, with execution identity `-A10-01-AM1`.
- **Receipts:** chained in stream `bb-referee-eu-runs-v1`.

The W1e v1 results are included in the reported totals. Their receipts are available for verification, but the associated corpus is not included in this release. Independent public re-execution of these cases is therefore unavailable.

- **Counting:** graded = observed ACCEPT or REJECT; matching = graded and equal to the registered expectation. A native rejection that the registered rules classify as ERROR earns no enforcement credit.

| Sequence | Library (version evaluated) | Status | ERROR | Graded | Matching | NOT_SUPPORTED | Receipt |
|---|---|---|---|---|---|---|---|
| 5 | OWF sd-jwt **0.10.4** (Python) | **INCOMPLETE** | **8** | 5 | 3 | 1 | `python-sd-jwt/receipt.cbor` |
| 6 | @sd-jwt/core **0.19.0** (JavaScript) | COMPLETE | 0 | 13 | 11 | 1 | `sd-jwt-js/receipt.cbor` |
| 7 | @sd-jwt/core **0.25.1** (JavaScript) | COMPLETE | 0 | 14 | 14 | 0 | `sd-jwt-js-latest/receipt.cbor` |
| | **Total** | | **8** | **32** | **28** | **2** | |

W1e v1 had four arms. Three are counted above. The fourth, sequence 2 (a Rust library), is ratified but withheld pending private maintainer disclosure, so it is in no total and no row here.

## Discrepancies: W1E-N2 and W1E-N3 (sd-jwt 0.10.4 and @sd-jwt/core 0.19.0)
- **W1E-N2:** an extra well-formed Disclosure is appended, and no digest in the issuer JWT refers to it. Registered **REJECT** (RFC 9901 §7.1).
  - **Observed:** ACCEPT by sd-jwt 0.10.4 and by @sd-jwt/core 0.19.0.
- **W1E-N3:** one digest value is listed twice in `_sd`. Registered **REJECT** (RFC 9901 §7.1 step 4).
  - **Observed:** ACCEPT by sd-jwt 0.10.4 and by @sd-jwt/core 0.19.0.

The evaluated implementations accepted inputs that the registered RFC 9901 expectations required them to reject. These observations do not establish a security vulnerability or demonstrated security impact.

**Contrasting result:** @sd-jwt/core **0.25.1** REJECTed both W1E-N2 and W1E-N3, as registered (14 graded, 14 matching).

## Versions available at the time of publication (looked up 1 Dec 2026, read-only)
- **sd-jwt on PyPI:** the latest published version is **0.10.4**, the version evaluated. No newer version is published.
- **@sd-jwt/core on npm:** the version tagged `latest` is **0.25.1**, which was also evaluated (sequence 7). Pre-release builds (`2.0.4-next.*`) exist under a separate tag and were not evaluated.

## Python ERRORs
- **Cases:** N1, N4, N5, N6, N7, M1, M2 and M3.
- **What happened:** the library's native outcome was a rejection, but it was raised outside the library's own error path (`jwcrypto.jws.InvalidJWSSignature`, or a builtin `ValueError`). The registered normalization rule NORM-PROC-1.5a classifies these as ERROR. They receive no grade.

## Scope
- One library version, on the invoked path, in the registered configuration. Not a ranking and not a conformance rating.
- The corpus was written by Black Box Protocol, with TEST keys.
