# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. TSL-CWT-v1 satisfiability and discrimination cross-check (standing clearance step).
# Written independently of tools/tsl2-generate.ts, in a different language and with a different CBOR implementation (cbor2),
# from profile CF8-TSL-CWT-P1 and draft-ietf-oauth-status-list-21. EXPECTED_CHECK maps each REJECT case to the one check its
# registered basis names; it was written from the registered basis text in EXPECTATIONS.json before this script was first run.
# Pass condition: controls fail no check; every REJECT case fails exactly its expected check and nothing else.
# Usage: python3 -I tools/tsl2-crosscheck.py <corpusDir>   (needs 'cryptography' and 'cbor2')
import base64, json, os, sys, zlib
from datetime import datetime, timezone
import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

EXPECTED_CHECK = {
    "CWT-01": "STATUS_VALUE", "CWT-02": "STATUS_VALUE", "CWT-03": "IDX_RANGE", "CWT-04": "SLT_SUB", "CWT-05": "SLT_SIGNATURE",
    "CWT-06": "SLT_EXP", "CWT-07": "SLT_TYP", "CWT-08": "SLT_BITS", "CWT-09": "SLT_LST", "CWT-10": "SLT_SIGNATURE",
    "CWT-11": "SLT_CLAIM", "CWT-12": "SLT_IAT", "CWT-13": "SLT_TAG", "CWT-14": "STATUS_VALUE", "CWT-15": "REF_SIGNATURE",
    "CWT-16": "REF_EXP", "CWT-17": "SLT_TYP", "CWT-18": "SLT_TTL",
}

def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def sign1(raw, jwk, failed, prefix):
    """Decode a COSE_Sign1; check tag 18, alg -8 and the Ed25519 signature. Returns (protected map, claims map)."""
    obj = cbor2.loads(raw)
    if isinstance(obj, cbor2.CBORTag):
        if obj.tag != 18:
            failed.append(prefix + "_TAG")
        arr = obj.value
    else:
        failed.append(prefix + "_TAG")
        arr = obj
    prot_b, _unprot, payload_b, sig = arr
    prot = cbor2.loads(prot_b) if prot_b else {}
    if prot.get(1) != -8:
        failed.append(prefix + "_ALG")
    tbs = cbor2.dumps(["Signature1", prot_b, b"", payload_b])
    try:
        Ed25519PublicKey.from_public_bytes(b64d(jwk["x"])).verify(sig, tbs)
    except (InvalidSignature, ValueError):
        failed.append(prefix + "_SIGNATURE")
    return prot, cbor2.loads(payload_b)

def check_case(text, ctx, keys, index, corpus):
    failed, missing = [], []
    ref = int(datetime.strptime(ctx["referenceTimeUtc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    _, rc = sign1(b64d(text), keys["issuer"], failed, "REF")
    if not isinstance(rc.get(4), int) or rc[4] < ref:
        failed.append("REF_EXP")
    sl = (rc.get(65535) or {}).get("status_list")
    if not isinstance(sl, dict) or not isinstance(sl.get("uri"), str) or not isinstance(sl.get("idx"), int):
        failed.append("STATUS_LIST_FIELDS")
        return failed, missing
    path = index.get(sl["uri"])
    if path is None:
        missing.append(f"statuslists/INDEX.json[{sl['uri']}]")
        return failed, missing
    prot, lc = sign1(open(os.path.join(corpus, path), "rb").read(), keys["statusIssuer"], failed, "SLT")
    if prot.get(16) != "application/statuslist+cwt":
        failed.append("SLT_TYP")
    if lc.get(2) != sl["uri"]:
        failed.append("SLT_SUB")
    if not isinstance(lc.get(6), int):
        failed.append("SLT_IAT")
    if 4 in lc and (not isinstance(lc[4], int) or lc[4] < ref):
        failed.append("SLT_EXP")
    if 65534 in lc and (not isinstance(lc[65534], int) or lc[65534] <= 0):
        failed.append("SLT_TTL")
    st = lc.get(65533)
    if not isinstance(st, dict):
        failed.append("SLT_CLAIM")
        return failed, missing
    bits = st.get("bits")
    if bits not in (1, 2, 4, 8):
        failed.append("SLT_BITS")
        return failed, missing
    try:
        raw = zlib.decompress(st.get("lst", b""))
    except zlib.error:
        failed.append("SLT_LST")
        return failed, missing
    pos = sl["idx"] * bits
    if pos // 8 >= len(raw):
        failed.append("IDX_RANGE")
        return failed, missing
    if (raw[pos // 8] >> (pos % 8)) & ((1 << bits) - 1) != 0:  # least significant bits first
        failed.append("STATUS_VALUE")
    return failed, missing

def main():
    corpus = sys.argv[1]
    ctx = json.load(open(os.path.join(corpus, "context.json")))
    keys = json.load(open(os.path.join(corpus, "keys.public.json")))
    index = json.load(open(os.path.join(corpus, "statuslists", "INDEX.json")))
    exps = json.load(open(os.path.join(corpus, "EXPECTATIONS.json")))["cases"]
    rows, ok = [], True
    for c in sorted(exps, key=lambda c: c["caseId"]):
        cid, exp = c["caseId"], c["expected"]
        failed, missing = check_case(open(os.path.join(corpus, "inputs", f"{cid}.txt")).read().strip(), ctx, keys, index, corpus)
        want = [] if exp == "ACCEPT" else [EXPECTED_CHECK[cid]]
        verdict = "OK" if failed == want and not missing else "FAIL"
        ok &= verdict == "OK"
        rows.append({"caseId": cid, "expected": exp, "failedChecks": failed, "expectedChecks": want, "inputsMissing": missing, "verdict": verdict})
    print(json.dumps({"schema": "bb-tsl2-crosscheck-1", "allOk": ok, "rows": rows}, indent=2))
    sys.exit(0 if ok else 1)

main()
