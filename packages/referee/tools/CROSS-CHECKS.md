# Corpus cross-checks (Python)

Copyright Black Box Protocol. Licensed under Apache-2.0. Run instructions added in v1.0.1 (G13).

Each script in this folder rebuilds the registered expectation of every case of one corpus from the input bytes, independently of the corpus generator, and compares the two. A cross-check shows that the corpus inputs and their registered expectations agree with each other. It does not test any library.

## Install (once)

Requires Python 3.13 (or a later 3.x).

Linux or macOS:

```
python3 -m venv .xc-venv
.xc-venv/bin/pip install --require-hashes -r packages/referee/tools/requirements-crosscheck.txt
```

Windows (PowerShell):

```
py -3 -m venv .xc-venv
.xc-venv\Scripts\pip install --require-hashes -r packages/referee/tools/requirements-crosscheck.txt
```

The requirements file pins `cryptography` 50.0.2 (with `cffi` and `pycparser`) and `cbor2` 6.3.0, with every published file hash.

## Run

From the repository root, with `PY=.xc-venv/bin/python` (Windows: `.xc-venv\Scripts\python`) and `C=packages/referee/corpus`:

| Corpus | Command |
|---|---|
| eaa-sdjwtvc-v1, qeaa-sdjwtvc-v1, pubeaa-sdjwtvc-v1 | `$PY -I packages/referee/tools/eaa1-crosscheck.py $C` |
| haip-sdjwtvc-v2 | `$PY -I packages/referee/tools/haip2-crosscheck.py $C/haip-sdjwtvc-v2` |
| sdjwt-kb-v1 | `$PY -I packages/referee/tools/kb1-crosscheck.py $C/sdjwt-kb-v1 packages/referee/grading/LF2-CASE-CHECKS-v2.json` |
| sdjwt-kb-v2 | `$PY -I packages/referee/tools/kb2-crosscheck.py $C/sdjwt-kb-v2 $C/sdjwt-kb-v2/EXPECTATIONS.json` |
| sdjwt-kb-v3 | `$PY -I packages/referee/tools/kb3-crosscheck.py $C/sdjwt-kb-v3 $C/sdjwt-kb-v3/EXPECTATIONS.json` |
| sdjwt-kb-v4 | `$PY -I packages/referee/tools/kb4-crosscheck.py $C/sdjwt-kb-v4 $C/sdjwt-kb-v4/EXPECTATIONS.json` |
| mdoc-issuerauth-v1 | `$PY -I packages/referee/tools/mdoc1-crosscheck.py $C/mdoc-issuerauth-v1 $C/mdoc-issuerauth-v1/EXPECTATIONS.json` |
| mdoc-issuerauth-v2 (Annex B certificates) | `$PY -I packages/referee/tools/mdoc2-annexb-check.py $C/mdoc-issuerauth-v2` |
| pid-sdjwtvc-v1 | `$PY -I packages/referee/tools/pid1-crosscheck.py $C/pid-sdjwtvc-v1` |
| rp-access-cert-qualified-v1 | `$PY -I packages/referee/tools/qrpa1-crosscheck.py $C/rp-access-cert-qualified-v1` |
| rp-access-cert-np-v1, wrprc-v1, wrp-identifier-v1 | `$PY -I packages/referee/tools/rp2-crosscheck.py $C` |
| rp-access-cert-v1 | `$PY -I packages/referee/tools/rpa1-crosscheck.py $C/rp-access-cert-v1` |
| tsl-jwt-v1 | `$PY -I packages/referee/tools/tsl1-crosscheck.py $C/tsl-jwt-v1` |
| tsl-cwt-v1 | `$PY -I packages/referee/tools/tsl2-crosscheck.py $C/tsl-cwt-v1` |
| oid4vci-proof-v1 | `$PY -I packages/referee/tools/vci1-crosscheck.py $C/oid4vci-proof-v1` |
| oid4vp-kb-binding-v1 | `$PY -I packages/referee/tools/vp2-crosscheck.py $C/oid4vp-kb-binding-v1 $C/oid4vp-kb-binding-v1/EXPECTATIONS.json` |
| sdjwtvc-x5c-v1 | `$PY -I packages/referee/tools/xk1-crosscheck.py $C/sdjwtvc-x5c-v1 $C/sdjwtvc-x5c-v1/EXPECTATIONS.json` |

Each script prints one row per case and ends with an "all as registered" line. It exits 0 when every case agrees with its registered expectation.

**Withheld artifacts.** Some corpus files are withheld from the public release because they contain local environment identifiers (`packages/referee/corpus/WITHHELD-ARTIFACTS.tsv`). A script that needs a withheld file cannot run on the public release; it stops with a missing-file error.
