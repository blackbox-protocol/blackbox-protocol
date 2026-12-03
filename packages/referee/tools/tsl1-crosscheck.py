# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. TSL-JWT-v1 satisfiability and discrimination cross-check (results amendment 2, standing clearance step).
# Written independently of tools/tsl1-generate.ts, in a different language, from profile CF4-TSL-P1 and the Token Status List
# draft it cites (draft-21). For every frozen case it shows (a) that every input a check needs is in the case file,
# context.json, keys.public.json or statuslists/ (via statuslists/INDEX.json), and (b) which checks the case fails.
# EXPECTED_CHECK below maps each REJECT case to the one check its registered basis names; it was written from the
# registered basis text in EXPECTATIONS.json before this script was first run.
# Pass condition: controls fail no check; every REJECT case fails exactly its expected check and nothing else.
# Usage: python3 -I tools/tsl1-crosscheck.py <corpusDir>   (needs the 'cryptography' package)
import base64, json, os, sys, zlib
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

EXPECTED_CHECK = {
    "TSL-01": "STATUS_VALUE", "TSL-02": "STATUS_VALUE", "TSL-03": "IDX_RANGE", "TSL-04": "SLT_SUB", "TSL-05": "SLT_SIGNATURE",
    "TSL-06": "SLT_EXP", "TSL-07": "SLT_TYP", "TSL-08": "SLT_BITS", "TSL-09": "SLT_LST", "TSL-10": "SLT_SIGNATURE",
    "TSL-11": "REF_EXP", "TSL-12": "STATUS_CLAIM", "TSL-13": "STATUS_LIST_FIELDS", "TSL-14": "STATUS_VALUE", "TSL-15": "SLT_CLAIM",
}

def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def ed_ok(jwk, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(b64d(jwk["x"])).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False

def check_case(token, ctx, keys, index, corpus):
    failed, missing = [], []
    ref = int(datetime.strptime(ctx["referenceTimeUtc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    h, p, s = token.split("~")[0].split(".")
    rp = json.loads(b64d(p))
    if not ed_ok(keys["issuer"], f"{h}.{p}".encode(), b64d(s)):
        failed.append("REF_SIGNATURE")
    if not isinstance(rp.get("exp"), int) or rp["exp"] < ref:
        failed.append("REF_EXP")
    sl = (rp.get("status") or {}).get("status_list") if isinstance(rp.get("status"), dict) else None
    if sl is None:
        failed.append("STATUS_CLAIM")
        return failed, missing
    if not isinstance(sl.get("uri"), str) or not isinstance(sl.get("idx"), int):
        failed.append("STATUS_LIST_FIELDS")
        return failed, missing
    path = index.get(sl["uri"])
    if path is None:
        missing.append(f"statuslists/INDEX.json[{sl['uri']}]")
        return failed, missing
    lt = open(os.path.join(corpus, path)).read().strip()
    lh_s, lp_s, ls_s = lt.split(".")
    lh, lp = json.loads(b64d(lh_s)), json.loads(b64d(lp_s))
    if lh.get("typ") != "statuslist+jwt":
        failed.append("SLT_TYP")
    if not ed_ok(keys["statusIssuer"], f"{lh_s}.{lp_s}".encode(), b64d(ls_s)):
        failed.append("SLT_SIGNATURE")
    if lp.get("sub") != sl["uri"]:
        failed.append("SLT_SUB")
    if "exp" in lp and (not isinstance(lp["exp"], int) or lp["exp"] < ref):
        failed.append("SLT_EXP")
    st = lp.get("status_list")
    if not isinstance(st, dict):
        failed.append("SLT_CLAIM")
        return failed, missing
    bits = st.get("bits")
    if bits not in (1, 2, 4, 8):
        failed.append("SLT_BITS")
        return failed, missing
    try:
        raw = zlib.decompress(b64d(st.get("lst", "")))
    except zlib.error:
        failed.append("SLT_LST")
        return failed, missing
    idx = sl["idx"]
    pos = idx * bits
    if pos // 8 >= len(raw):
        failed.append("IDX_RANGE")
        return failed, missing
    value = (raw[pos // 8] >> (pos % 8)) & ((1 << bits) - 1)  # least significant bits first
    if value != 0:
        failed.append("STATUS_VALUE")
    return failed, missing

def main():
    corpus = sys.argv[1]
    ctx = json.load(open(os.path.join(corpus, "context.json")))
    keys = json.load(open(os.path.join(corpus, "keys.public.json")))
    index = json.load(open(os.path.join(corpus, "statuslists", "INDEX.json")))
    exps = json.load(open(os.path.join(corpus, "EXPECTATIONS.json")))
    cases = exps.get("cases", exps)
    exp_by_id = {c["caseId"]: c["expected"] for c in (cases if isinstance(cases, list) else cases.values())}
    rows, ok = [], True
    for cid in sorted(exp_by_id):
        token = open(os.path.join(corpus, "inputs", f"{cid}.txt")).read().strip()
        failed, missing = check_case(token, ctx, keys, index, corpus)
        exp = exp_by_id[cid]
        want = [] if exp == "ACCEPT" else [EXPECTED_CHECK[cid]]
        verdict = "OK" if failed == want and not missing else "FAIL"
        ok &= verdict == "OK"
        rows.append({"caseId": cid, "expected": exp, "failedChecks": failed, "expectedChecks": want, "inputsMissing": missing, "verdict": verdict})
    print(json.dumps({"schema": "bb-tsl1-crosscheck-1", "allOk": ok, "rows": rows}, indent=2))
    sys.exit(0 if ok else 1)

main()
