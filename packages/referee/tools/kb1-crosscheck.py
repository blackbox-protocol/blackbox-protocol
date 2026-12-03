# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. KB-v1 satisfiability and discrimination cross-check (results amendment 2, standing clearance step).
# Written independently of tools/kb1-generate.ts, in a different language, from the CF3-KB-P1 profile and RFC 9901 (SD-JWT)
# sections 7.1 and 7.3. It shows, for every frozen KB-v1 case, (a) that every input a check needs is in the case file,
# context.json or keys.public.json, and (b) which registered checks the case fails. Pass condition for clearance:
#   controls (expected ACCEPT) fail no check; every REJECT case fails at least one check, and only checks that
#   LF2-CASE-CHECKS-v2.json lists for that case.
# Usage: python3 -I tools/kb1-crosscheck.py <corpusDir> <caseChecksJson>   (needs the 'cryptography' package)
import base64, hashlib, json, os, sys
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def jpart(s: str):
    return json.loads(b64d(s))

def ed_ok(jwk, signing_input: bytes, sig: bytes) -> bool:
    if not (isinstance(jwk, dict) and jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519" and isinstance(jwk.get("x"), str)):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(b64d(jwk["x"])).verify(sig, signing_input)
        return True
    except (InvalidSignature, ValueError):
        return False

def check_case(token: str, ctx, keys):
    """Return (failed_checks, inputs_missing). A check that cannot run because an earlier one failed is not reported."""
    failed, missing = [], []
    parts = token.split("~")
    issuer_jwt, disclosures, kb = parts[0], parts[1:-1], parts[-1]
    h, p, s = issuer_jwt.split(".")
    payload = jpart(p)
    if not ed_ok(keys.get("issuer"), f"{h}.{p}".encode("ascii"), b64d(s)):
        failed.append("ISSUER_SIGNATURE")
    sd = set(payload.get("_sd", []))
    for d in disclosures:
        if base64.urlsafe_b64encode(hashlib.sha256(d.encode("ascii")).digest()).rstrip(b"=").decode() not in sd:
            failed.append("DISCLOSURE_DIGEST")
    if kb == "":
        failed.append("KB_REQUIRED")
        return failed, missing
    kh_s, kp_s, ks_s = (kb.split(".") + ["", ""])[:3]
    kh, kp = jpart(kh_s), jpart(kp_s)
    cnf = payload.get("cnf")
    jwk = cnf.get("jwk") if isinstance(cnf, dict) else None
    if jwk is None:
        failed.append("KB_KEY_FROM_CNF")
    if kh.get("alg") == "none" or ks_s == "":
        failed.append("KB_ALG_NONE")
    elif jwk is not None and not ed_ok(jwk, f"{kh_s}.{kp_s}".encode("ascii"), b64d(ks_s)):
        failed.append("KB_SIGNATURE")
    if kh.get("typ") != "kb+jwt":
        failed.append("KB_TYP")
    for name, key in (("KB_NONCE", "nonce"), ("KB_AUDIENCE", "aud")):
        if key not in ctx:
            missing.append(f"context.{key}")
        elif kp.get(key) != ctx[key]:
            failed.append(name)
    ref = int(datetime.strptime(ctx["referenceTimeUtc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    iat = kp.get("iat")
    if not isinstance(iat, int) or abs(iat - ref) > 300:
        failed.append("KB_IAT_WINDOW")
    presented = token[: len(token) - len(kb)]  # everything up to and including the last '~' before the KB-JWT
    want = base64.urlsafe_b64encode(hashlib.sha256(presented.encode("ascii")).digest()).rstrip(b"=").decode()
    if kp.get("sd_hash") != want:
        failed.append("KB_SD_HASH")
    return failed, missing

def main():
    corpus, mapping = sys.argv[1], sys.argv[2]
    ctx = json.load(open(os.path.join(corpus, "context.json")))
    keys = json.load(open(os.path.join(corpus, "keys.public.json")))
    exps = json.load(open(os.path.join(corpus, "EXPECTATIONS.json")))
    cases = exps.get("cases", exps)
    exp_by_id = {c["caseId"]: c["expected"] for c in (cases if isinstance(cases, list) else cases.values())}
    listed = json.load(open(mapping))["cases"]["BBP-SDJWT-KB-CORPUS-v1"]
    rows, ok = [], True
    for cid in sorted(exp_by_id):
        token = open(os.path.join(corpus, "inputs", f"{cid}.txt")).read().strip()
        failed, missing = check_case(token, ctx, keys)
        exp = exp_by_id[cid]
        allowed = set(listed.get(cid, []))
        if exp == "ACCEPT":
            verdict = "OK" if not failed and not missing else "FAIL"
        else:
            verdict = "OK" if failed and set(failed) <= allowed and not missing else "FAIL"
        ok &= verdict == "OK"
        rows.append({"caseId": cid, "expected": exp, "failedChecks": failed, "registeredChecks": sorted(allowed), "inputsMissing": missing, "verdict": verdict})
    print(json.dumps({"schema": "bb-kb1-crosscheck-1", "allOk": ok, "rows": rows}, indent=2))
    sys.exit(0 if ok else 1)

main()
