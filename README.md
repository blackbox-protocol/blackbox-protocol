# Black Box Protocol v1.0.2

## Overview

Black Box Protocol provides tools for evaluating software implementations against registered technical expectations and recording their observed outcomes in cryptographically signed receipts.

This release focuses on digital identity interoperability, including selective-disclosure credentials, credential presentation and issuance, status mechanisms, mobile documents and European digital identity profiles.

## Included in this release

- Frozen test corpora and registered expectations.
- Receipt formats and independent receipt verification tools.
- Command-line tools.
- A local reproduction runner.
- Three reference adapters: SD-JWT JavaScript, OWF SD-JWT Python and Auth0 mDL (the Auth0 mDL adapter ships but cannot reproduce from the public release, because its corpus artifacts are withheld — see the reproduction section below).
- Public cross-checks, methodology documentation and cleared research results.

The commercial referee engine, multi-library orchestration, complete adapter fleet, corpus generators, authoritative Gate and MCP evaluate_gate are not included.

What an independent reader can check today with only the published files is: each receipt's signature, its hash bindings, the frozen inputs and their registered expectations, and the receipt recheck. The larger private system — a signed append-only transparency log with an independent witness, hash-chained decisions, a verifier that re-derives verdicts, three checker implementations on two signature libraries agreeing, replay refusal, reproducible builds, and a single command that runs green on three operating systems — is **not in this release and is not exercised by the worked example**; in particular, tampering with a transparency-log entry or a chain link is a private-system check the example does not cover.

## Release identity

Release version: 1.0.2 (release name "Black Box Protocol v1.0.2"). v1.0.2 is a documentation-and-example release on top of v1.0.1. It adds the worked SD-JWT example (`clean-run/`), the signed supplement record (`packages/repro/SUPPLEMENT.md`) and the documentation corrections listed under "Corrections in v1.0.2" below. The public package versions (@blackbox/core, @blackbox/verify, @blackbox/repro, the CLI and @blackbox/mcp-server), and the research results, receipts, corpora, trust material and tools, are unchanged from v1.0.1 — byte-for-byte, apart from the additive files and the documentation edits of this release. (v1.0.1 itself added, over v1.0.0, the self-run runner and adapter contract, the `bb-recheck` bin, the cross-check run instructions and a clean refusal message for the Auth0 reproduction; the research results, receipts and corpora are those of v1.0.0, unchanged.)

Publication key fingerprint (SHA-256 of the raw 32-byte Ed25519 public key): `d5b073dc259d4fedd2cea71aed73e90c70990a1e5f871ad7376c464b21110bf7`. This is the same key as v1.0.1 (no key rotation). Always compare the full value — never an abbreviation alone. Obtain the fingerprint independently from the project website and confirm it matches this value and the key before trusting a publication signature.

Release commit: the commit named in the signed publication manifest.

Export manifest SHA-256: recorded in the signed publication manifest.

Corpus root hashes (the 25 corpora in this release; packages/referee/corpus/<directory>/ROOT-SHA256.txt):

| Corpus | Directory | input-root | freeze-root |
|---|---|---|---|
| BBP-PID-SDJWTVC-CORPUS-v1 | pid-sdjwtvc-v1 | 0fb0e6682237f7fdd447234706284a6198ba8353dd681af4f8ebdf0d0a6ae526 | 9209718a899826b74eb9d86d19efadff15b7831206d145e3dde7d79be5c573ce |
| BBP-RP-ACCESS-CERT-CORPUS-v1 | rp-access-cert-v1 | 0f420f449e426aeaec82fcdd494ff602355410c17c3ffb2f5f023aaa82f8207b | 2b4331b12e2679ad337850db2afe8d24d7c284b1930840962ef6edb6ba364a5e |
| BBP-LOTE-PID-CORPUS-v2 | lote-pid-v2 | 7283bd65289b88aab84481fa6b85c90b85372755e8f48d433263949a487a4ad9 | e88f8114e740898640d69dc2cde2ff172610747f8ae1574072c4362ebdc86491 |
| BBP-HAIP-SDJWTVC-CORPUS-v2 | haip-sdjwtvc-v2 | 3bf8b8a71a17a0af79fcb6543eeaf8acbea2de6c88540527f8d40d4ccc4e9b12 | 5b012ce756118ca149afd5a63db9a5b9cc99c1d8067464b8fdcfd7e0de8e8d98 |
| BBP-WRP-IDENTIFIER-CORPUS-v1 | wrp-identifier-v1 | 8417aa163cb001be972cbe51ab3d3e9d8cd99941c9db616a6938d27cc7d628c7 | e8359d6d30122069b4e6678d58c9fcd01d87a1aeb9f150b02b2f4defd50dc672 |
| BBP-RP-ACCESS-CERT-NP-CORPUS-v1 | rp-access-cert-np-v1 | a4109a23af6d570d1a43db5143685019c6794e4730ec71d37b5d6cb8e2844e2f | 56bb16a5fa2685778c977b9ff23d2cad4b8aa54f6ae0917e5f9c391016317788 |
| BBP-WRPRC-CORPUS-v1 | wrprc-v1 | 980a9dbfffb5f9736d2e91c5268206dc624096b3c26a97caae2af7898fa3f78c | f68af42faf30668305a59f6fa4b8caaf2a653de4210daba83b9789f597fc7afa |
| BBP-RP-ACCESS-CERT-QUALIFIED-CORPUS-v1 | rp-access-cert-qualified-v1 | 9d9ad015eb3717d99384bf7e16f41f62cc1fc0bb30371c10f2155f195e4d31f7 | 9fd603f9af14805d780573acf838faea0eab8d623291e3b04cec05c1a45780ac |
| BBP-EAA-SDJWTVC-CORPUS-v1 | eaa-sdjwtvc-v1 | c1a4dcd510e191b4d7007001a4071a57e82d05632484e04efafe4cddad77e8c7 | f8fa93d5f05342a5aa38d4296707f3ce67adf2f836f971232fdd3eee46db2332 |
| BBP-QEAA-SDJWTVC-CORPUS-v1 | qeaa-sdjwtvc-v1 | 0f4b94f3b80b797c18b99fd56c7d9dd5d5418b924d2f6147a77c925a4f0db722 | 69f54b40c4d89db4ee166f77405f43c7d4267c7578390f730f53d14284af0934 |
| BBP-PUBEAA-SDJWTVC-CORPUS-v1 | pubeaa-sdjwtvc-v1 | 6d4acda7f80003dff0d8db9c2f5e344ead21312e1e2b27424a1241140b8468a1 | 2b78f45725725288b83375182a2b1963fa3c5d63659ba498de63fea1a8627714 |
| BBP-MDOC-ISSUERAUTH-CORPUS-v1 | mdoc-issuerauth-v1 | b0693aef1cfcd5c8448681b867e6b6fe554f2b9d6723d3188a3e1211b134bd92 | 805177f2845b2e2c562a62fc0bdb494f5b5887977282cbf19e9761125ff18910 |
| BBP-SDJWT-CORPUS-v2.1 | sdjwt-v2.1 | 8322665418bd0afa1a8ce95c738401f2eb7102b67044a5924abc4f0ce38c0d54 | d68216f7a8f4871f7cfb217c954f7baad65ccdf00a5e1b7e2d075f0ad6c034ec |
| BBP-SDJWT-CORPUS-v2.3 | sdjwt-v2.3 | 2ad8be64d2f8360feba2dc89713f1191cc24997e0c461edc945d492b945e4048 | 3793ca4579d47f4e9bdfcd645830aa38d8b8115110e964973fe85ab415f245bd |
| BBP-SDJWT-KB-CORPUS-v1 | sdjwt-kb-v1 | 080ec6cb3c67a33255362dad492944c2ece6c871855ae08bb4d88498d57f31a2 | 9317a4eb53f80be84276ca24a2504d4fd21fbd5e85f74c82da54a8a62f7ddd7b |
| BBP-TSL-JWT-CORPUS-v1 | tsl-jwt-v1 | 5ea6ddfbcd7af75433e2ee23c680110a4c70edcf2973daefda260e0fae62ce47 | d77f463ced161d31204ccf8a51f1f853e5f983819bb1943aa0fde3e6a51a2f41 |
| BBP-TSL-CWT-CORPUS-v1 | tsl-cwt-v1 | 7d503164a06f31ed5c59f01970a82ccf033c29b4ee4f759defcc497235e16fc2 | 61c08a9aadf1babc42d060ac2e1cff836c932db625b99aa8c84af21469bd2696 |
| BBP-OID4VCI-PROOF-CORPUS-v1 | oid4vci-proof-v1 | 85a9602309a6f440f410779211a19fad7897710a71414646001f844b6efdd798 | 15d356f24b796d82edb709ce81deaf8582636f0560b0c9da34a2c8e15140a020 |
| BBP-OID4VP-DCQL-CORPUS-v1 | oid4vp-dcql-v1 | e72b045835497a73a1791507b7fe24035aa64bc11a6e35aac9f02e310a0eeace | cd9229aebd45bacefa8b2d3ff62e65fc2834ecc781572b71f71a95c7a6afd8b3 |
| BBP-MDOC-ISSUERAUTH-CORPUS-v2 | mdoc-issuerauth-v2 | d1d0725279fb1a85334e140c3581ee669361f6121de9445c851e3f7795058a28 | 30388fa6659cf4746f996c6cb4429842e97a4c7296a732c741098cdb5cd2c71f |
| BBP-OID4VP-KB-BINDING-CORPUS-v1 | oid4vp-kb-binding-v1 | 6c08b081c926c2321d247ebaab28fb631c78d3d7e39f275f05f776d10c554123 | 6e8fd20751b2658c4460137e825168088d0f44b65e86aa93617df067dfd32ca6 |
| BBP-SDJWT-KB-CORPUS-v2 | sdjwt-kb-v2 | 08c4fafde04663f00e5b736a45fc65931d9a61a625f56dad13cbe1c635a20a08 | a212abb55b73e7ba2294ba489dfd1535474806ff53e867190965ddfe2390bc78 |
| BBP-SDJWT-KB-CORPUS-v3 | sdjwt-kb-v3 | a83499f8c6bbc90ccda06aa98841e64b72fe49d2456e6548d4b8a33cc2b399d0 | 66aa95870751d460b84335b593d7c822a7242372725c8f19591c0d4c11b9b44b |
| BBP-SDJWT-KB-CORPUS-v4 | sdjwt-kb-v4 | 73e6a3867f437ba3dab55ad3a22e1e421e9f544d51acb15cbd1f9943d2b4594a | da72f2f22d5eab1eaa36d86214ef1aecd13cca906ba543230e0b19629b1b2cc7 |
| BBP-SDJWTVC-X5C-CORPUS-v1 | sdjwtvc-x5c-v1 | ed16cc5e24ed926ed3250a9b073adbf2d9d23c31a16f58f4a48f359ba44efce8 | eb31816d587a0b256b845acc568999694a6f3fb20772c31326d8e73d16c68af1 |

Six of these corpora (mdoc-issuerauth-v2, oid4vp-kb-binding-v1, sdjwt-kb-v2, sdjwt-kb-v3, sdjwt-kb-v4 and sdjwtvc-x5c-v1) are published by the Owner's decision although their corpus clearance is not complete; their own README or VERSIONS.md says so.

Publication manifest: `publication-manifest.json` with its detached signature, published next to the release. It names the release commit and the export manifest SHA-256. From v1.0.1 it also names the publication key fingerprint (`publicationKey.fingerprintSha256`), and `verify-publication` checks that field against `--fingerprint` and against the key. Correction (v1.0.1): earlier wording of this section said the manifest names the fingerprint; the v1.0.0 manifest does not. For v1.0.0, the fingerprint is checked only against the key and the separately published value.

What the Owner's signature covers: exactly the bytes of `publication-manifest.json`. The publication key signs, with Ed25519, the ASCII string `BB-PUBLICATION-MANIFEST-SIG-1`, one zero byte, then those bytes. The manifest names the release commit, the SHA-256 of the export manifest (one line `<sha256>  ./<path>` per file of this repository, paths in byte order), the result receipts and the qualification evidence. To recompute the export-manifest SHA-256 from a clone, run from its root `find . -type f -not -path './.git/*' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum -t | sha256sum` (on macOS use `shasum -a 256` for both `sha256sum` calls) and compare it with the value the manifest names.

Release qualification: The signed publication manifest records the qualification status, platforms and evidence applicable to this release.

## Corrections in v1.0.2

v1.0.2 corrects documentation only; no result, receipt, corpus, trust file or tool changed.

| Topic | v1.0.1 wording | v1.0.2 correction |
|---|---|---|
| recheck on Linux | implied component-dependent receipts "reach PASS" on Linux | a bare clone is INCOMPLETE on every platform; after `kit:install` the three reference adapters' receipts reach PASS — **8 on Linux and macOS, 4 on Windows** (a Python filesystem-path artifact); every other component-dependent receipt cannot reach PASS from what this release publishes |
| reproduction counts | "30 publicly reproducible cases, 15 Python" without scope | these are self-run **parity** counts (what the runner re-executes), distinct from the recheck PASS count (0 from files; 8 Linux+macOS / 4 Windows after `kit:install`) |
| Auth0 mDL adapter | listed as a reference adapter | ships but cannot reproduce from the public release (its corpus artifacts are withheld) |
| worked-example case CF2-D05 | described as "the ACCEPT control" | a positive ACCEPT **case**, not a control; the control-gate cases are the separate `CTRL-*` cases |
| tamper demonstration | "change a single byte" of evidence | change a recorded **value** (case CF2-K01 `REJECT`→`ACCEPT`) → FAIL exit 1, reason `plan hash … does not match pin`; a whitespace-only change PASSes by design (recheck compares canonical content, not raw bytes) |
| private-system scope | not stated in the example | the transparency log + witness, hash-chained decisions, verifier re-derivation, three checkers, replay refusal, reproducible build and one-command-three-OS run are a **private** system, not in this release and not exercised by the example (exercised in private tests, not demonstrated here) |
| qualification pass signal | implied by CI status | decided by the independent **E07 judge** over captured outputs, not a CI badge or run conclusion |

Website copy, the evidence page and earlier announcements are corrected to match; the earlier website test-count and verification-vector figures are withdrawn and recorded as superseded in the "Previous release" block below (and corrected on the website).

### Previous release (v1.0.1) — superseded values

This block is the single place these v1.0.1 values are recorded. They are **superseded** by
v1.0.2 and must not be quoted elsewhere as current:

- v1.0.1 export file count: **1135** → superseded by the v1.0.2 export file count recorded in the v1.0.2 signed publication manifest (`exportFileCount`).
- v1.0.1 export manifest SHA-256: **59a1f9446b3ecbc0e80e86d47a6e01e95ccd2c391b42a5d0d86d707c9009ba25** → superseded by the v1.0.2 export manifest SHA-256 recorded in the v1.0.2 signed publication manifest (`exportManifestSha256`).
- v1.0.1 source commit: **5b2138341a85fe665e94513e550d333e493f928e**; v1.0.1 tag commit `7a49d90a0ebf9ccf5cb03acbecec8b0bc00d2352`.
- Earlier website test-count figure: **573 tests** → withdrawn. The public release has no single "573" figure; its own test suites report counts per package.
- Earlier website verification-vectors figure: **231 verification vectors** → withdrawn. The public release ships no countable "verification vectors" artifact.

The publication key fingerprint is unchanged (`d5b073dc259d4fedd2cea71aed73e90c70990a1e5f871ad7376c464b21110bf7`, same key, no rotation).

## Reproduce the results locally

Clone the repository, install the documented prerequisites and execute:

```
corepack enable
corepack pnpm install --frozen-lockfile
corepack pnpm -r build
cd packages/repro
npm run kit:install
npm run reproduce -- --run sd-jwt-js-v2.3
```

Prerequisites: Node.js 22.22.2 (`.node-version`), pnpm 9.0.0 (via corepack; on Windows, `corepack enable` needs an administrator shell when Node.js is installed under Program Files, and the `corepack pnpm` commands work without it), npm, and Python 3 (3.13 on Linux for the Python receipts' pinned venv layout; `npm run kit:install -- --python <python3.13>`). `kit:install` installs the three reference adapters from their lockfiles only (`npm ci`; `pip install --require-hashes`). Reproduction installs hash-verified packages at the versions the receipts pin; the original run's packages were not hash-pinned, recorded as debt. Of the 30 publicly reproducible cases, 15 are Python (this is the self-run **parity** count — how many cases the reproduction runner re-executes — not the recheck PASS count, which is 0 from the files alone and 8 on Linux and macOS / 4 on Windows after `kit:install`); they were observed in earlier clean-environment tests (WSL2 Ubuntu, and GitHub-hosted Ubuntu, macOS and Windows runners); clean-run/COUNTS.md states which figures were re-measured on these files. Run names: sd-jwt-js-v2.1, sd-jwt-js-v2.3, python-sd-jwt-v2.1, python-sd-jwt-v2.3, and auth0-mdl-run-2, which currently refuses on the public release because its corpus artifacts are withheld (script `packages/repro/src/native-runner.ts`).

New-machine rehearsal notes: install **Node.js 22.22.2 from nodejs.org** (the Windows `winget` package cannot install this exact version); `git clone --branch v1.0.2 https://github.com/blackbox-protocol/blackbox-protocol`; on **Windows** pass the interpreter explicitly, `npm run kit:install -- --python python`; `pnpm`/`npm` peer-dependency and funding warnings during install are harmless and do not affect the frozen-lockfile result.

The reproduction runner displays local native observations alongside recorded native observations. It does not reproduce the complete official grading process or assign aggregate scores.

Recorded native outcomes are available at:

packages/repro/NATIVE-OUTCOMES.json

Full reproduction instructions: packages/repro/REPRODUCTION.md

Corpus cross-checks (Python scripts that rebuild each corpus's registered expectations from its inputs) are listed with their hash-pinned dependencies and run commands in packages/referee/tools/CROSS-CHECKS.md.

## Test your own implementation in 10 minutes

From this release, you can run **your own** SD-JWT verifier against one of the three SD-JWT corpora that have a published grading map and grade it with the rules our published results use. You get a **self-run**: a report and a receipt signed with a TEST key that you create. A self-run is not a Black Box Protocol result. It is not reviewed by us and does not enter our register.

**Install** the workspace and the reference kit (as above), then go to the runner:

```
cd packages/repro
```

**See which corpora can be self-run.** It lists BBP-SDJWT-CORPUS-v2.3, BBP-SDJWT-CORPUS-v2.1 and BBP-SDJWT-KB-CORPUS-v1, the corpora with a published grading map:

```
npm run referee -- list
```

**Run the worked example** (an adapter for @sd-jwt/core written the way a vendor would write one):

```
npm run referee -- run --corpus BBP-SDJWT-CORPUS-v2.3 --adapter "node examples/sd-jwt-core-adapter.mjs" --declaration examples/sd-jwt-core-adapter.declaration.json --out ../../my-self-run --new-test-key ../../my-TEST-key.pem
```

It prints the controls, the counts and one row per case. It writes these files to `my-self-run/`: `report.json`, `report.txt`, the raw adapter output and `receipt.SELF-RUN.cose`.

**Prerequisite — install the reference kit first.** The worked example loads `@sd-jwt/core`, so run `npm run kit:install` in `packages/repro` before the command above; it fetches the reference adapters from the npm registry (and needs Python 3.13 for the Python reference adapter). Without the kit — for example offline — the adapter cannot load its library, so the controls are graded ERROR and the run stops at CONTROL-FAILED (exit 2) before any case runs. That is the control gate working as designed, not a fault in your own adapter.

**Write your adapter.** Copy `examples/sd-jwt-core-adapter.mjs` into any language. The rules:

- read `<corpusDir> <corpusId> <caseId> <inputRelPath>` from the command line;
- call your library's verification **once**;
- print **one JSON line**;
- exit 0.

Then copy the declaration and list what your configuration actually checks. Run the worked example again with your own `--adapter` and `--declaration`.

The full contract, grading rules and exit codes are in [docs/ADAPTER-CONTRACT.md](docs/ADAPTER-CONTRACT.md); the JSON Schemas are in `docs/schemas/`.

**What protects the result:**

- **Controls run first.** An adapter that accepts or rejects everything stops at CONTROL-FAILED, and no case runs.
- **Bad output earns no grade.** A crash, a timeout, a wrong input hash or garbage output is graded ERROR, never ACCEPT or REJECT.
- **Undeclared checks earn no grade.** A case that needs a check your declaration does not list is NOT_SUPPORTED, whatever your library returned.

**The same runner reproduces our published outcomes.** With the shipped reference declarations, it reproduces the published graded outcome of each of the 30 LF2 reference-adapter case executions (11 graded, 12 NOT_SUPPORTED, 7 ERROR): `npm run self-run-parity`. (`referee list` reports the per-corpus case counts of the three self-runnable corpora; the 30 here are the reference-adapter parity executions, a separate count.) The Python reference adapter's library-frame test reads POSIX paths, so run its part on Linux or macOS.

## Check a receipt

After the workspace install, one command checks every published receipt (`packages/repro/results` and `items/launch/results`):

```
cd packages/verify
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts
```

The same command is available as the package's `bb-recheck` bin: `node packages/verify/bin/bb-recheck.mjs` from the repository root. It takes the same arguments.

To check only some receipts, name a run folder or a directory (for example `src/recheck.ts ../repro/results/sd-jwt-js-v2.3`). This works for receipts outside a chain. The EU run receipts form one chain, so a single EU run folder on its own reports a chain FAIL (the earlier links are missing from what was named). For an EU run, check the whole EU results folder and read that run's row: `src/recheck.ts ../../items/launch/results` (exit 3: no FAIL; the chain row is one `WITHHELD_LINK`). Add `--chain` to print only the receipt-chain check. The command needs no private engine and no git history. The signers come from the published TEST trust material in `packages/referee/trust` (public keys and bundles only), and each corpus is found by its own identifier.

**A bare clone is INCOMPLETE on every platform; INCOMPLETE is expected, not a failure.** Some receipts show INCOMPLETE rather than PASS because a pinned component (for example the Python adapter's environment) is not present on the host; the receipt still verifies its signature and bindings, and INCOMPLETE always carries a registered reason. With the comparison tool and the three published reference adapters installed (`npm run kit:install`), the receipts whose adapters are among those three reach PASS — **8 on Linux and macOS, 4 on Windows**. The 4-vs-8 difference is only a filesystem-path artifact of the two Python receipts: they match the Linux `lib/python3.13/site-packages` layout on macOS but not the Windows `Lib\site-packages` layout. Every other component-dependent receipt cannot be completed from what this release publishes, because its adapter is not published — this is most runs (see the reason `COMPONENTS_NOT_ON_HOST` below). Receipts that are INCOMPLETE for other registered reasons — a corpus not shipped in this release, or the EU receipt chain's single `WITHHELD_LINK` — stay INCOMPLETE on every platform. All of this is documented in [docs/RECHECK.md](docs/RECHECK.md); `recheck` reports exit 3 (no FAIL).

It prints one row per receipt (`run | status | reason`) and one row per receipt chain:

- **PASS**: the signature verifies under the published TEST trust material, every signed binding re-derives from `evidence.json`, every pinned component re-hashes to its pin, and every corpus the plan names re-derives its recorded roots and expectations.
- **INCOMPLETE** (never PASS), always with one or more registered reasons:
  - `CORPUS_NOT_IN_RELEASE`: signature and bindings verified; the corpus is not in this release (the W1e v1 runs).
  - `CORPUS_ARTIFACTS_WITHHELD`: corpus artifacts are withheld because they contain local environment identifiers; their committed digests are in `packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`.
  - `COMPONENTS_NOT_ON_HOST`: adapter components that the receipt pins are not on this host. This applies to most runs, whose adapters are not public, and to the Python receipts off the Linux python3.13 layout.
  - `WITHHELD_LINK`: One receipt in the published execution sequence is withheld pending maintainer disclosure. Available chain links can be checked, but complete chain continuity cannot currently be established publicly. The withheld link establishes neither successful validation nor evidence tampering.
- **FAIL**: anything that does not verify. That includes a signature, a signer in no published bundle, a changed evidence file, a component with another hash, a corpus that does not match its roots or expectations, a `run-exit.json` that names another receipt, and a broken chain link.

Exit 0 = all PASS; 3 = no FAIL, some INCOMPLETE; 1 = any FAIL, or an INCOMPLETE without a registered reason.

Receipt verification checks applicable format, signatures and evidence requirements. It does not establish that every underlying expectation or observed outcome is correct.

One corpus exception: the original `EXPECTATIONS.json` of `rp-access-cert-v1` (RP access certificate, legal person) is withheld because it contains a local environment identifier, so the recheck cannot compare that corpus's expectations with the plan of the receipt that uses it (it prints "NOT SHOWN" for that check). A sanitized copy is published for reading only: `docs/derivatives/rp-access-cert-v1.EXPECTATIONS.DERIVATIVE.json`. It is a DERIVATIVE, not the hash-bound original; it differs from the original only in the removed local path, and it states the original's SHA-256.

## Check the publication signature

The TEST keys that sign the result receipts are public, so a receipt signature alone does not show who published it. The Owner's publication signature over `publication-manifest.json` does. Get the publication key's fingerprint from the Owner's separate announcement (not from the release files), then run, after the workspace install:

```
cd packages/verify
node ../../node_modules/tsx/dist/cli.mjs src/verify-publication.ts <publication-manifest.json> <publication-manifest.sig> <publication-key.pub.hex> --fingerprint <fingerprint> --export <second clean clone>
```

The command refuses to run without `--fingerprint`. It verifies the Ed25519 signature over `BB-PUBLICATION-MANIFEST-SIG-1`, a zero byte and the manifest bytes, and checks that the public key's SHA-256 equals the fingerprint. With `--export <dir>`, it also recomputes the export manifest of that directory (every file except `.git`, as above) and requires its SHA-256, and the SHA-256 of every result receipt the manifest lists, to match. Point `--export` at a second clone that has not been installed or built: installing and building add files. Exit 0 = valid; 1 = any check fails.

## MCP server

The release includes an MCP server (`packages/mcp-server`, stdio only, holds no key) with four read-only tools: `inspect_receipt`, `verify_receipt` (seven-axis verification against a trust bundle the client supplies; replay is reported as `not_evaluated`), `check_replay` (normalizes a replay scope and checks the shape of a nonce and counter; records nothing) and `check_chain`. After the workspace install, run `node packages/mcp-server/bin/blackbox-mcp-server.mjs` (Node 22.18 or newer). The `evaluate_gate` tool is not in this release.

`check_chain` limit: it takes only the receipts it is given and has no input for a trusted previous chain head. It therefore cannot check the published EU receipt chain, which starts from a withheld link: on those receipts it reports a broken chain. Use `src/recheck.ts --chain` (above) for the published chain. A trusted-head input is planned for v1.1.

## Results summary

Source: `items/launch/results/RESULTS-REGISTER-2.md` (results register 2). It covers every Chair-ratified, publication-cleared run, with counts recomputed from each run's signed evidence. The historical nine-run register (`items/launch/results/RESULTS-REGISTER.md`) is kept unchanged; for its nine runs, the recomputed counts are equal.

Excluding one confounded run (the first SpruceID isomdl run, which rejected its own positive control because of a certificate-profile incompatibility, so its outcomes cannot show that the intended faults were discriminated), the register's totals cover 24 runs and 376 planned case executions: 277 graded, 262 of them matching their registered expectations, 79 NOT_SUPPORTED and 20 ERROR. With that run kept, as recorded, the totals are 25 runs, 389 planned, 281 graded, 266 matching, 87 NOT_SUPPORTED and 21 ERROR. A further 13 cases were classified NOT_EXECUTABLE outside the planned executions (LF11).

| Measure | 24 runs (excluding the confounded run) | All 25 runs |
|---|---|---|
| Planned | 376 | 389 |
| Graded | 277 | 281 |
| Matching | 262 | 266 |
| NOT_SUPPORTED | 79 | 87 |
| ERROR | 20 | 21 |

One counted arm is INCOMPLETE: the W1e v1 OWF sd-jwt 0.10.4 (Python) run has 8 ERROR (native rejections raised outside the library's own error path, which the registered rules do not grade), 5 graded, 3 matching and 1 NOT_SUPPORTED. W1e v1 had four arms: three are counted here, and the fourth (a Rust library) is ratified but withheld pending private maintainer disclosure.

The W1e v1 results are included in the reported totals. Their receipts are available for verification, but the associated corpus is not included in this release. Independent public re-execution of these cases is therefore unavailable. Their receipts verify cryptographically (signature and bindings) with the public verifier, which reports them INCOMPLETE (`CORPUS_NOT_IN_RELEASE`) because their corpus is not in this release.

Not counted in these totals: 5 withheld runs (see "Withheld observations"); the LF7 walt.id run, whose receipt and evidence are not published (see "Capability observations"); 3 runs not counted because their results ratification is not confirmed (the earlier @sd-jwt/core 0.25.1 runs on corpora v2.1 and v2.3, and one OpenID4VP arm); and the unsuccessful executions. Unsuccessful executions are retained for methodological transparency and excluded from graded-result totals.

NOT_SUPPORTED identifies checks unavailable within the evaluated operation. ERROR identifies executions that could not receive an ordinary outcome grade. Agreement with an expectation does not establish complete implementation correctness.

Public re-execution: The public reproduction kit re-executes 30 cases across four SD-JWT runs and reproduces their recorded native outcomes. Of these, 11 contribute to the graded results, 12 are classified as NOT_SUPPORTED, and seven as ERROR. (These are self-run **parity** counts — what the reproduction runner re-executes — and are distinct from the recheck PASS count, which is 0 from the published files alone and 8 on Linux and macOS / 4 on Windows after `kit:install`.) Reproduction does not independently repeat the grading process. These 11 are the only graded executions in the 24-run totals that can currently be re-executed with the public kit: the Auth0 mDL run is limited because two artifacts of its frozen corpus are withheld (see "Withheld observations"), the W1e v1 corpus is not in this release, and the other runs need adapters that are not public. The receipts of every counted run remain published and can be checked with the public verifier; receipt verification is not re-execution. The four reproducible runs were ratified by the Chair on 2 December 2026; their two corpus v2.1 runs are inconclusive (every case ERROR), and ratification accepts their dispositions, not a validation.

## Evaluated libraries

Libraries whose runs are counted in results register 2:

| Library | Evaluated version |
|---|---|
| Auth0 mDL (@auth0/mdl) | 3.0.1 |
| OWF mdoc (@owf/mdoc) | 0.11.0 |
| pymdoccbor | 1.4.0 |
| SpruceID isomdl | 0.2.0 |
| EUDI Verifier REST (eudi-srv-verifier-endpoint) | 0.9.2 |
| VC-K (at.asitplus.wallet:vck-jvm) | 9.0.0 |
| Multipaz (org.multipaz:multipaz-jvm) | 0.102.0 |
| Procivis ONE Core (procivis/one-core) | 1.91.2 |
| @sd-jwt/core | 0.19.0 and 0.25.1 |
| OWF sd-jwt (Python) | 0.10.4 |
| OWF dcql | 5.0.1 |
| @sd-jwt/sd-jwt-vc (Token Status List, JWT) | 0.25.1 |
| OWF token-status-list (CWT) | 0.9.0 |
| @openid4vc/openid4vci | 0.11.0 |
| EUDI SD-JWT library (eudi-lib-jvm-sdjwt-kt) | 0.20.1 |
| EU DSS (eu.europa.ec.joinup.sd-dss) | 6.5.1 |

Some evaluated implementations share underlying dependencies, so results are not independent samples.

## Receipt signing

These research receipts use TEST signing keys. They demonstrate receipt-format verification and evidence integrity checks, but do not establish authenticated publisher identity. Publicly derived demonstration keys provide no exclusive signing authority.

The publication manifest provides a separate publisher signature over the released evidence. The two kinds of key are distinct: the TEST research keys sign the result receipts and carry no publisher identity, while the separate publication key signs only the publication manifest; its fingerprint is published with the release. Neither kind of signature establishes that the original experiment, its registered expectations or its observed outcomes were scientifically correct: a receipt signature shows the recorded bytes are intact (TEST-key integrity), and the publication signature adds publisher identity — correctness of the underlying research is a separate matter the signatures do not attest.

Third-party COSE verification: the receipts are standard COSE_Sign1 structures, but their protected header carries string labels (for example `issuer_id` and `counter`). pycose (tested with 1.1.0) refuses unknown header attributes by default, so decode with `Sign1Message.decode(data, allow_unknown_attributes=True)` before verifying. This is a known limitation of the current receipt format and is recorded for the next format version.

## Withheld observations

Certain evaluated observations are temporarily withheld pending private maintainer review. Published results and totals reflect the released evidence only. Withheld observations must not be interpreted as untested cases or successful outcomes.

Certain ratified results and associated receipts are temporarily withheld pending private maintainer disclosure. Public verification of the complete receipt chain is therefore unavailable at this time.

Certain original corpus artifacts are withheld because they contain local environment identifiers. Their original cryptographic commitments are preserved; public reproduction of the affected cases is currently limited.

In total, 5 ratified or recorded runs (their results and receipts) are withheld pending private maintainer disclosure, and 20 corpus files are not published: 19 because they contain local environment identifiers and 1 TEST private-key file. The withheld files and their original sizes and SHA-256 digests are listed in `packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`.

Withheld results, including ratified ones, are excluded from published graded totals and are distinguished from publicly reproducible results.

## Capability observations

W1e v1 (AM1), OWF sd-jwt 0.10.4 (Python) and @sd-jwt/core 0.19.0: The evaluated implementations accepted inputs that the registered RFC 9901 expectations required them to reject. These observations do not establish a security vulnerability or demonstrated security impact. On the same corpus, @sd-jwt/core 0.25.1 matched all 14 of its graded expectations.

These are capability and interoperability observations, not vulnerability findings, signature bypass claims or assessments of the implementation's overall security.

walt.id (id.walt:waltid-sd-jwt, LF7 run-1): this run is not in the totals and no observation from it is published as a result. Its signed evidence pins the library's components by local file paths (local environment identifiers), so neither its receipt nor its evidence can be published unchanged, and its outcomes could not be verified from this release (Chair ruling, 2 Dec 2026). The historical LF7 results record (`items/launch/results/lf7/RESULTS.md`) is kept as written, with a note that the walt.id arm is outside the v1.0 totals.

## Research corrections

Research corrections, 3 December 2026 (apply to Black Box Protocol v1.0):

- **LF9-F3, documentation reference.** The observed default issuer-trust behaviour is documented in the EUDI Verifier endpoint v0.9.2 README, "Configuring trust". It concerns the evaluated configuration and is not a vulnerability finding.

## Pinned specification revisions

Each corpus pins the specification text it was written against. Corpora are frozen and are not re-pinned when a specification changes, so a newer revision may exist. No claim is made about later revisions.

| Corpus (directory) | Pinned revision |
|---|---|
| sdjwt-v2.1, sdjwt-v2.3, sdjwt-kb-v1 | RFC 9901 (SD-JWT); SD-JWT VC draft-ietf-oauth-sd-jwt-vc-26 |
| sdjwt-kb-v2, sdjwt-kb-v3 | RFC 9901 |
| sdjwt-kb-v4, sdjwtvc-x5c-v1 | RFC 9901 (kb-v4); SD-JWT VC draft-ietf-oauth-sd-jwt-vc-27 |
| tsl-jwt-v1, tsl-cwt-v1 | Token Status List draft-ietf-oauth-status-list-21 |
| oid4vci-proof-v1 | OpenID for Verifiable Credential Issuance 1.0 (final) |
| oid4vp-dcql-v1, oid4vp-kb-binding-v1 | OpenID for Verifiable Presentations 1.0 (final), source commit e819ed3 |
| haip-sdjwtvc-v2 | OpenID4VC High Assurance Interoperability Profile (HAIP) 1.0 |
| lote-pid-v2 | ETSI TS 119 602 V1.1.1 (2025-11), with ETSI TS 119 182-1 V1.2.1 |
| wrp-identifier-v1, wrprc-v1 | ETSI TS 119 475 V1.2.1 |
| rp-access-cert-v1, rp-access-cert-np-v1, rp-access-cert-qualified-v1 | ETSI TS 119 411-8 V1.1.1 (2025-10); rp-access-cert-np-v1 also ETSI TS 119 475 V1.2.1 |
| eaa-sdjwtvc-v1, qeaa-sdjwtvc-v1, pubeaa-sdjwtvc-v1 | ETSI TS 119 472-1 V1.2.1, standalone profile (the version is recorded in the clearance ruling and in `packages/referee/corpus/VERSIONS.md`, not in the corpus files); qeaa and pubeaa also EN 319 412-5 V2.6.1 |
| pid-sdjwtvc-v1 | ARF Annex 2.02 (repository commit f5789a77) and the PID Rulebook (catalogue commit 36f8adcf); no ARF or Rulebook version number is recorded |
| mdoc-issuerauth-v1, mdoc-issuerauth-v2 | ISO/IEC 18013-5:2021 (pinned public PDF) |

SD-JWT VC appears at two draft revisions: the corpora written first pinned draft -26, and the later ones (sdjwt-kb-v4, sdjwtvc-x5c-v1) pinned draft -27, the draft current when each was written. Frozen corpora are not re-pinned, so both revisions remain.

Corpora in this release without executed published results (inputs and expectations only; no counted run uses them): pid-sdjwtvc-v1 (PID), haip-sdjwtvc-v2 (HAIP), wrp-identifier-v1, wrprc-v1, rp-access-cert-qualified-v1, eaa-sdjwtvc-v1 (non-qualified EAA), sdjwt-kb-v3 and oid4vp-kb-binding-v1.

The reproduction runner (`npm run reproduce`) runs only the five named reference runs. Since v1.0.1, the self-run runner (`npm run referee`, section "Test your own implementation in 10 minutes") accepts any adapter that follows docs/ADAPTER-CONTRACT.md. It works on the three SD-JWT corpora that have a published grading map (sdjwt-v2.1, sdjwt-v2.3, sdjwt-kb-v1); every other corpus is refused. Its results are self-runs, not Black Box Protocol results.

## Limitations

ISO/IEC 18013-7 is outside the evaluated scope.

Some expectations are registered profile choices, not universal specification requirements: the ±300-second holder-binding window (RFC 9901 requires an acceptable window but no fixed duration), issuer-key resolution only from the JWS header, and issuer-key resolution only from inline X.509 certificates with one registered test root (SD-JWT VC also permits issuer metadata and certificates under applicable policy). An implementation that differs on these points disagrees with the profile, not necessarily with the specification.

ISO/IEC 18013-5 expectations use a pinned public PDF. Equivalence with the ANSI IBR copy remains unconfirmed.

ARF traceability is DRAFT. No direct HLR coverage or conformity assessment is claimed.

Android-dependent and Swift/iOS comparator executions are outside this release's executed coverage.

Local reproduction covers the three supplied reference adapters, not the entire implementation register.

Some historical receipts pin files by their path relative to the build's Python virtual environment (for example `py/venv/lib/python3.13/site-packages/...`), limiting environment-dependent rechecking on machines without that layout. This is recorded as a receipt-format limitation. Other known platform and component-path restrictions (Windows-style pins, the Windows venv layout, pins relative to the repository root and the `--components` option) are listed in packages/repro/REPRODUCTION.md, section "Platform and component-path restrictions".

Receipt verification is distinct from action authorization. Replay was not evaluated in this release.

Authoritative Gate functionality and its associated durability guarantees are outside this release's scope. The Gate is not distributed in v1.0, and verifying a receipt confers no authority to execute any action.

The held trust-runtime implementation and its associated tests are not distributed in v1.0. A known file-store concurrency defect remains unresolved in that implementation.

## Disputing an expectation

Maintainers and researchers may challenge registered expectations, specification interpretations, capability classifications or recorded observations.

Contact for methodology disputes (separate from the security address): hello@blackboxprotocol.dev

Include the receipt identifier or the corpus identifier and case identifier, the claim you dispute, the applicable specification clause and your supporting evidence (a reproduction or the library source line). Do not include confidential information or unpublished vulnerability details.

Disputes and their outcomes are recorded. Corrections are recorded through versioned amendments. Historical results remain distinguishable from subsequent corrections.

## Security reports

Report potential security issues privately to security@blackboxprotocol.dev.

Do not submit confidential security findings through public methodology issues.
## Licence

Copyright 2026 Black Box Protocol.

Eligible public code, reproduction tools and cross-checks are licensed under Apache-2.0. Eligible published research results are licensed under CC BY 4.0.

Third-party material retains its applicable licence terms. The commercial referee engine is not distributed under these public licences.

See LICENSE, NOTICE and packages/cli/third-party-licenses/ (bundled into the CLI) and docs/licensing/third-party-licenses/.

## Independence

Research materials and code in this release were produced with AI assistance, under the review process actually used (a Chair, a second reviewer and the Owner); this does not imply certification by independent experts.

Reviewer roles named in the records:

- **Owner**: the project owner, who makes the publication and disclosure decisions and holds the publication key.
- **Chair**: the reviewer who issues the rulings (ratifications, clearances and corrections) that the records cite.
- **Second reviewer**: an independent second review of methods and documents, called "45" in the records.

AI models served in the Chair and second-reviewer roles. Their rulings, reviews and ratifications are recorded dispositions over the evidence they cite, not external authority or certification.

Black Box Protocol is an independently developed project. It is not affiliated with or endorsed by the European Commission, ISO, ETSI, the OpenID Foundation or the evaluated software providers.

Its research results are technical observations, not formal conformity assessments.
