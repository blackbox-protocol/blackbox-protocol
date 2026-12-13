# Adapter contract 1 (self-run)

Copyright Black Box Protocol. Licensed under Apache-2.0. Applies from v1.0.1.

This contract lets you run **your own** SD-JWT verifier against a published Black Box Protocol corpus and grade it with the same rules our published results use. You write a small **adapter** program in any language, plus a **declaration** file, and run `npm run referee -- run ...` (in `packages/repro`).

What you get is a **self-run**: a report and a receipt signed with a TEST key that you create. Every file is labelled:

> SELF-RUN: produced by the party that ran it. Not a Black Box Protocol result; not reviewed or ratified by Black Box Protocol.

A self-run is not added to our results, is not reviewed by us, and does not appear in our register.

## 1. Which corpora can be self-run

Only a corpus that has a **published grading map** can be self-run. A grading map lists, for every case, the named checks that the case relies on. v1.0.1 publishes one map, `packages/referee/grading/LF2-CASE-CHECKS-v2.json`. It covers:

| Corpus | Cases |
|---|---|
| BBP-SDJWT-CORPUS-v2.3 | 12 |
| BBP-SDJWT-CORPUS-v2.1 | 3 |
| BBP-SDJWT-KB-CORPUS-v1 | 16 |

`npm run referee -- list` prints the same list. Any other corpus is refused with `NO_GRADING_MAP` before anything runs. The runner checks the map's SHA-256 against its pinned value, and each corpus against its recorded roots (`ROOT-SHA256.txt`; also listed in the README table). Any changed file refuses the run.

## 2. The adapter: a process

The runner starts your adapter once per case:

```
<your command> <corpusDir> <corpusId> <caseId> <inputRelPath>
```

- `corpusDir`: absolute path of the corpus folder. It holds `context.json` (nonce, audience, reference time) and `keys.public.json` (the TEST issuer key as a JWK).
- `inputRelPath`: the case input, relative to `corpusDir` (one compact SD-JWT, UTF-8, trailing newline).
- The working directory is a fresh temporary folder. The budget is 30 seconds per case (`--budget-ms` changes it). A process over budget is stopped and recorded as TIMEOUT.

Your adapter calls **your library's own verification function once**, with a fixed configuration, adds no checks of its own, and then:

- prints **exactly one line** of JSON on stdout;
- exits with code **0**, whatever the verdict.

### The result line (`docs/schemas/adapter-result-1.schema.json`)

```json
{"schema":"bb-eu-adapter-result-2","adapterId":"my-verifier","library":{"name":"my-sd-jwt","version":"2.4.0"},
 "corpusId":"BBP-SDJWT-CORPUS-v2.3","caseId":"CF2-D01","inputSha256":"<sha256 hex of the input file bytes>",
 "verdict":"REJECT","rejection":{"errorClass":"InvalidDisclosure","origin":"library","message":"..."},
 "callbackFaults":[],"configuration":{"passed":{"...":"the options object you gave the library"}}}
```

| Field | Rule |
|---|---|
| `schema` | `bb-eu-adapter-result-2` (the format our reference adapters already print) |
| `adapterId`, `library.version` | must equal your declaration |
| `corpusId`, `caseId` | must equal the arguments you were given |
| `inputSha256` | SHA-256 (hex) of the input file bytes as you read them |
| `verdict` | `ACCEPT` when the library's verification returned normally; `REJECT` when it refused |
| `rejection` | `null` for ACCEPT. For REJECT: `errorClass` (non-empty) and `origin`: `"library"` only if the refusal was raised by the library's own verification code; `"adapter"` if your adapter failed (could not read a file, threw a type error, and so on) |
| `callbackFaults` | required if your declaration says `reportsCallbackFaults: true`. Each entry is `{role: "issuer" or "holder", reason}`. Use it when a key callback could not do its job. Reasons: `KEY_ABSENT`, `KEY_TYPE_OUTSIDE_PROFILE`, `KEY_LOAD_FAILED`, `VERIFY_CALL_THREW`, `CNF_MALFORMED`, `HOLDER_KEY_ABSENT` |
| `configuration.passed` | the exact options you gave the library. It must be the same on every line of a run |

Do not print anything else on stdout. Write logs to stderr.

## 3. The declaration (`docs/schemas/adapter-declaration-1.schema.json`)

```json
{"schema":"bb-adapter-declaration-1","adapterId":"my-verifier","library":{"name":"my-sd-jwt","version":"2.4.0"},
 "adapterClass":"VERIFIER","nativeOperation":"Verifier.verify(token, options)",
 "capabilities":["PARSE","DIGEST","SIGNATURE"],
 "availableChecks":["DISCLOSURE_PARSE","DISCLOSURE_DIGEST","DISCLOSURE_STRUCTURE","SD_ALG","ISSUER_SIGNATURE","ISSUER_ALG_NONE"],
 "reportsCallbackFaults":false,"faultMode":"A9","rejectionRule":{"kind":"origin-field"}}
```

- `adapterClass`: `VERIFIER` for a full SD-JWT verifier, or `LIMITED` for a configuration that performs only part of verification.
- `capabilities`: from PARSE, DIGEST, SIGNATURE, KEY-BINDING, VC-PROFILE, ISSUER-METADATA. Name only what the function you call actually does in your configuration.
- `availableChecks`: names from the grading map's `checks` list. A check is available when the function you call performs it with the inputs your configuration gives it. **Name only checks you can point to in your library's source for that function.** Our own runs had to correct two availability lists after reading the source (see `items/launch/results/lf2/RESULTS-AMENDMENT-1.md` and `RESULTS-AMENDMENT-3.md`). The report marks your list as **self-declared**.
- `rejectionRule`: vendors use `{"kind":"origin-field"}`. Our two shipped reference adapters use registered rules (`lf2-js`, `lf2-python`) that decide library origin from the error type, as their pre-registration requires.
- `faultMode`: `A9` (default). `A7` exists only to reproduce our published v2.1/v2.3 runs.

## 4. Grading (NORM-PROC-1)

Each case is graded once, with no retries, by the earliest rule in this list that applies:

1. The process did not start: ERROR. It ran past the budget: TIMEOUT.
2. Exit code not 0, not exactly one stdout line, or not JSON: ERROR.
3. Binding fields differ from the invocation or the declaration (`schema`, `adapterId`, `library.version`, `corpusId`, `caseId`, `inputSha256`), or `callbackFaults` is missing when declared: ERROR.
4. A verdict other than ACCEPT with `rejection: null`, or REJECT with a non-empty `errorClass`: ERROR.
5. A REJECT whose origin is not the library: ERROR (5a).
6. Callback faults: holder-role `KEY_ABSENT` only gives DELEGATED_TO_CALLER (counted apart). Holder-role `KEY_ABSENT` or `KEY_TYPE_OUTSIDE_PROFILE` gives NOT_SUPPORTED. Anything else, including any issuer-role fault, gives ERROR (5b).
7. Eligibility comes before both verdicts. If the case needs a capability or a check that your declaration does not list, it is NOT_SUPPORTED, whatever your library returned. A case missing from the grading map is ERROR.
8. Otherwise, the library verdict is the observed outcome.

Then:

- **Run rule.** If `configuration.passed` differs between lines, every line becomes ERROR.
- **Counting.** Graded = ACCEPT + REJECT. Matching = graded and equal to the corpus's `EXPECTATIONS.json`. NOT_SUPPORTED, DELEGATED_TO_CALLER, ERROR and TIMEOUT receive no grade. A run with any ERROR or TIMEOUT is INCOMPLETE, and the report lists those cases first.

**Controls run first.** The runner builds fresh controls with throwaway keys, in a temporary corpus whose `corpusId` is `LF2-CONTROLS`. Your adapter must handle them like any case:

| Control | Expected |
|---|---|
| CTRL-GOOD | ACCEPT |
| CTRL-BAD-PARSE | REJECT |
| CTRL-BAD-SIG (if you list ISSUER_SIGNATURE) | REJECT |
| Fault controls (if `reportsCallbackFaults`) | as registered |

If any control does not come back as expected, the run is CONTROL-FAILED and no corpus case runs. An adapter that accepts everything, or rejects everything, stops here.

These rules are the ones our published LF2 runs were graded under: the rule applied to each case is recorded as `rule=NORM-PROC-1.<n>` in every published LF2 receipt's `evidence.json`, and the ratified corrections are in `items/launch/results/lf2/` (RESULTS-AMENDMENT-1.md to RESULTS-AMENDMENT-4.md; machine-readable in CORRECTED-SUMMARY.json).

## 5. Output

The runner writes these files to `--out <dir>`, which must not exist yet:

| File | Contents |
|---|---|
| `report.json`, `report.txt` | the label, controls, counts and one row per case |
| `raw/<caseId>.stdout`, `raw/<caseId>.stderr` | your adapter's raw output for each case |
| `receipt.SELF-RUN.cose` | a COSE_Sign1 over the canonical `report.json`, Ed25519, signed with **your** TEST key (`--new-test-key <path>` creates one; `--key <pem>` uses an existing one) |
| `receipt.SELF-RUN.pub.hex` | your TEST public key |

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | complete |
| 2 | CONTROL-FAILED |
| 3 | INCOMPLETE (some ERROR or TIMEOUT) |
| 5 | refused (with a one-line reason) |

## 6. Limits

- SD-JWT only in v1.0.1. Three corpora, one grading map.
- Holder keys and KB-JWTs in the corpora are EdDSA.
- A matching REJECT shows that your library refused the input, not that it refused it for the registered reason.
- `availableChecks` is self-declared. Nobody checks it but you.
- Expectations are registered profile choices in places. See the README section "Limitations".
