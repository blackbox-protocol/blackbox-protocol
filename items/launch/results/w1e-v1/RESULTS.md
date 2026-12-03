# W1e v1 SD-JWT corpus (W1e-SDJWT-CORPUS-v1, 14 cases): execution inventory

Unsuccessful executions are retained for methodological transparency and excluded from graded-result totals.

Certain ratified results and associated receipts are temporarily withheld pending private maintainer disclosure. Public verification of the complete receipt chain is therefore unavailable at this time.

| Execution | Library | Chain sequence | Receipt SHA-256 | Status | Counts in graded totals |
|---|---|---|---|---|---|
| `sd-jwt-js-latest/` | @sd-jwt/core 0.25.1 | 1 | `3bf76d50e56df4de0dc0e6020f1d009eb2d8f7291b0fc2b5f4bced1929adfe96` | **NOT-RATIFIED**: 14 ERROR, registration defect (see `NOT-RATIFIED.md`) | no |
| `a Rust SD-JWT library (held for disclosure)/` | a Rust SD-JWT library (held for disclosure) | 2 | `979a6bcffc77b2ea017868a8776507b4d9b175157fc3455e94779f914ea9a7c3` | **RATIFIED** (Chair, 1 Dec): 8 graded, 7 matching, 1 nonmatching, 6 NOT_SUPPORTED. The nonmatching case is W1E-N3: registered REJECT, native ACCEPT. | no: withheld pending private maintainer disclosure (ratified internally; not publicly reproducible) |
| `sd-jwt-js/` | @sd-jwt/core 0.19.0 | none | none issued | **REFUSED**: missing run roster (see `REFUSED.md`) | no |

## W1E-N3 (rust)
- **Registered expectation:** REJECT (a digest appears twice in `_sd`; RFC 9901 section 7.1 step 4).
- **Native outcome:** ACCEPT.
- **Cause:** on the invoked path, the library's duplicate-digest check covers only digests that have a matching disclosure. In this input, the duplicated digest has none.
- **Classification:** a bounded capability observation, **not** a confirmed vulnerability. No security impact is claimed.

**Erratum (published copy, Owner decisions 1 Dec 2026).** This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `62d9cdffad151601a6c6dbc4d0cb3cbf6f387586fae54931fe0ec7f5c7b1078f`. No receipt or evidence file is altered.
