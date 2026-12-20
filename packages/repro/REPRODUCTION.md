# Reproducing the published reference results

Copyright Black Box Protocol. Apache-2.0. The referee engine and adapter fleet are NOT part of this release.

## Exact reproducible scope
| Run (results/) | Library, pinned | Corpus (frozen) | Cases | Ratification |
|---|---|---|---|---|
| sd-jwt-js-v2.1 | @sd-jwt/core 0.19.0 | BBP-SDJWT-CORPUS-v2.1 | 3 | ratified (Chair LF2 ruling, 2 Dec 2026); counted in the totals |
| sd-jwt-js-v2.3 | @sd-jwt/core 0.19.0 | BBP-SDJWT-CORPUS-v2.3 | 12 | ratified (Chair LF2 ruling, 2 Dec 2026); counted in the totals |
| python-sd-jwt-v2.1 | OWF sd-jwt 0.10.4 | BBP-SDJWT-CORPUS-v2.1 | 3 | ratified (Chair LF2 ruling, 2 Dec 2026); counted in the totals |
| python-sd-jwt-v2.3 | OWF sd-jwt 0.10.4 | BBP-SDJWT-CORPUS-v2.3 | 12 | ratified (Chair LF2 ruling, 2 Dec 2026); counted in the totals |
| auth0-mdl-run-2 | @auth0/mdl 3.0.1 | BBP-MDOC-ISSUERAUTH-CORPUS-v1 | 13 | ratified (R09); counted in the totals; public reproduction LIMITED (withheld corpus artifacts) |

The Ratification column follows `items/launch/results/RESULTS-REGISTER-2.md` (a release check compares the two).

- **30 cases are publicly reproducible:** the 4 SD-JWT runs above, through 2 reference adapters (SD-JWT JavaScript and OWF SD-JWT Python).
  - These 4 runs are counted in the register-2 totals (Chair LF2 ruling, 2 Dec 2026). Of the 30 cases, 11 contribute to the graded results, 12 are classified as NOT_SUPPORTED, and seven as ERROR. Reproduction does not independently repeat the grading process.
  - The two corpus v2.1 runs are inconclusive (every case ERROR); ratification accepts their dispositions, not a validation.
- **The Auth0 mDL run is limited.** It is counted in the totals, but two artifacts of its frozen corpus are withheld (local environment identifiers). The runner therefore refuses it on the public release with the corpus `missing:` message.
- **Of the 277 graded executions in the 24-run totals, 11 can currently be re-executed with this kit** (those of the 4 runs above). The others cannot:
  - the Auth0 run is limited as above;
  - the W1e v1 corpus is not in this release;
  - the other runs need adapters that are not public.
- **Every published receipt can still be verified** (see "Check the receipts"). Receipt verification is not re-execution.
- The adapter files in `configs/` are the exact bytes each published receipt pins (`configs/PROVENANCE.json`).
- **Python share:** 15 of the 30 cases are Python (OWF SD-JWT Python: v2.1 3 cases, v2.3 12 cases). They were reproduced in clean environments during the qualification of earlier candidates: WSL2 Ubuntu, and GitHub-hosted Ubuntu, macOS and Windows runners. The signed publication manifest records the qualification status, platforms and evidence applicable to this release.
- **Python dependencies:** reproduction installs hash-verified packages at the versions the receipts pin. The original run's packages were not hash-pinned; this is recorded as debt.
  - `configs/python-sd-jwt/py/requirements.lock` is the original, receipt-pinned lock (exact versions, no hashes). It is never edited.
  - `configs/python-sd-jwt/py/requirements-hashed.lock` lists the same versions with every file hash PyPI publishes for them. The kit installs from it with `pip --require-hashes`.
  - The installer then fails unless every installed version equals the receipt-pinned version, and unless the installed `sd_jwt/verifier.py` matches its receipt pin (sha256 519605f6…3cff).

## Install
Requirements:
- Node.js 22.22.2 (`.node-version`);
- pnpm 9.0.0 (`corepack enable`);
- npm;
- Python 3 (3.13 matches the pinned venv path).

From the root of a fresh clone of the public repository:

```
corepack enable
corepack pnpm install --frozen-lockfile
corepack pnpm -r build
cd packages/repro
npm run kit:install          # npm ci (lockfile integrity) for the two JS adapters; venv + pip --require-hashes (requirements-hashed.lock) for the Python adapter, then the version and verifier.py checks
```

## Run
From `packages/repro`:

```
npm run reproduce -- --run sd-jwt-js-v2.3      # or any run name above
npm test                                        # RK-0..RK-7: install present, NATIVE-OUTCOMES regenerates, tamper refused, control abort, 0 discrepancies
```

## Expected output
1. **Controls first.** Every control prints `ok`, and the run continues.
   - sd-jwt-js: CTRL-GOOD, BAD-PARSE, BAD-SIG, ADAPTER-FAULT, KEY-OUTSIDE-PROFILE.
   - python: CTRL-GOOD, BAD-PARSE, BAD-SIG.
   - auth0: CTRL-OK, ECHO, CLOCK.

   Any `MISMATCH` prints `ABORTED` and exits 2 before any corpus case runs.
2. **One line per case:** `case | native | published native | published graded`.
   - `native` is the library's own outcome through the pinned adapter.
   - The published columns are read from the signed run folder (`NATIVE-OUTCOMES.json` lists them all).
3. **The notice line:**
   > "Local raw observations and official graded results use different reporting methods (capability eligibility from the frozen mapping, pair credit, profile-policy separation, controls)."
4. **No aggregate is printed:** no fraction and no total.
5. **Exit codes:**
   - 0 when native = published native for every case;
   - 4 on any DISCREPANCY. A discrepancy is NOT by design: report it.
   - `auth0-mdl-run-2` exits non-zero with the corpus `missing:` message on the public release (withheld corpus artifacts).

## Check the receipts
The check works from a fresh clone: it needs no private engine and no git history. From the repository root, after the install above:

```
cd packages/verify
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts                          # every published receipt and the EU receipt chain
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts ../repro/results         # only the five receipts of this kit
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts --chain                  # only the receipt-chain check
npm test                                                                         # PV-1..PV-6 and RA-1..RA-12
```

**Where the inputs come from:**
- the signers: the published TEST trust material in `packages/referee/trust` and `packages/repro/trust` (public keys and bundles only);
- the corpora: `packages/referee/corpus`, each found by its own corpus identifier;
- the adapter components: `configs/`.

**Output:** one row per receipt (`run | status | reason`), then one row per receipt chain.

| Status / reason | Meaning |
|---|---|
| PASS | Signature, every signed binding, every pinned component and every named corpus (roots and expectations) verify |
| INCOMPLETE `CORPUS_NOT_IN_RELEASE` | Signature and bindings verified; the corpus is not in this release (W1e v1) |
| INCOMPLETE `CORPUS_ARTIFACTS_WITHHELD` | Corpus artifacts withheld (local environment identifiers); their committed digests are in `WITHHELD-ARTIFACTS.tsv`. This is the Auth0 run |
| INCOMPLETE `COMPONENTS_NOT_ON_HOST` | A pinned adapter component is not on this host: the runs whose adapters are not public, and the Python receipts off the Linux python3.13 layout (see below) |
| INCOMPLETE `WITHHELD_LINK` | The EU run receipts form one chain. It has exactly one gap, at a withheld receipt, which is not reconstructed. One receipt in the published execution sequence is withheld pending maintainer disclosure. Available chain links can be checked, but complete chain continuity cannot currently be established publicly. The withheld link establishes neither successful validation nor evidence tampering. |
| FAIL | Anything that does not verify: a signature, an unknown signer, an edited evidence file, a component or corpus that differs from its pin, a `run-exit.json` naming another receipt, a broken chain link |

INCOMPLETE is never PASS.

**Exit codes:**
- 0: all PASS;
- 3: no FAIL, some INCOMPLETE;
- 1: any FAIL, or an INCOMPLETE without a registered reason.

**The Python receipts:** they pin files by their path inside the Linux python3.13 virtual environment (`py/venv/lib/python3.13/site-packages/sd_jwt/verifier.py`). On another layout they are INCOMPLETE (`COMPONENTS_NOT_ON_HOST`), while their signature, bindings, derived judgment and corpus roots still verify. This is a receipt-format limitation.

## Troubleshooting
- **RK-0 fails:** run `npm run kit:install`; for Python pass `--python <python3.13>` to the installer.
- **"refused" or a thrown corpus error:** a corpus input no longer matches its frozen root. Restore the corpus files.
  - For `auth0-mdl-run-2` the refusal is expected on the public release (withheld artifacts).
- **CTRL-CLOCK-AUTH0 mismatch:** that control runs WITHOUT the frozen clock and expects the real host date to be after the MSO validity window. A host clock set into 2026-06 would fail it, correctly.
- **python-sd-jwt v2.1 cases print `ERROR(no adapter line)`:** that is the published native state too. The pinned adapter stops with KeyError 'issuer', because that corpus's keys file has no issuer entry.

## Receipts and keys
- **TEST keys:** these research receipts use TEST signing keys. They demonstrate receipt-format verification and evidence integrity checks, but do not establish authenticated publisher identity. Publicly derived demonstration keys provide no exclusive signing authority.
- **Publication key:** a published manifest signed by the Owner's dedicated publication key is checked with `src/verify-publication.ts` in `packages/verify` (the README, section "Check the publication signature"), which requires the key fingerprint the Owner publishes separately; the function behind it is `verifyPublicationManifest` in `@blackbox/verify`.

## Platform and component-path restrictions
Known restrictions on re-hashing the components a receipt pins (`plan.components[].artifact_path`). None affects the signature, the signed bindings or the corpus checks; an unresolved component makes a receipt INCOMPLETE (`COMPONENTS_NOT_ON_HOST`), never PASS. The adapters of the receipts named here are not public in v1.0, so these restrictions do not change today's results; they are listed so that a reader does not mistake them for tampering.
- **Default component location:** the recheck resolves component paths only under `packages/repro/configs` (the reproduction kit's reference configurations). `--components <dir>` names another root.
- **Pins relative to the repository root:** the DSS launch run, LF7 route C and the W1e v1 AM1 receipts pin some files by their path from the repository root (for example corpus files). With `--components <root of a clone>`, the shipped files among them re-hash and match (checked for the DSS run, 14 of its 32 pins, and LF7 route C, 4 of 22); the rest stay "not on this host".
- **Windows-style pins:** every component pin of `items/launch/results/lf5/tsl-owf-cwt` (7) and `items/launch/results/lf6/vci-openid4vc` (8) uses backslash separators, so these components could only ever resolve on Windows.
- **Windows virtual-environment layout:** the W1e v1 AM1 OWF sd-jwt (Python) receipt pins 2 files under `venv/Lib/site-packages`, the Windows layout.
- **Linux Python layout:** the kit's Python receipts pin `py/venv/lib/python3.13/site-packages/...` (section "Check the receipts"); on macOS, Windows or another Python version they are INCOMPLETE.
