# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. OID4VCI-proof-v1 satisfiability and discrimination cross-check (standing clearance step).
# Written independently of tools/vci1-generate.ts, in a different language, from profile CF7-VCI-P1 and OpenID4VCI 1.0 final
# (jwt proof type; Credential Request proofs parameter). EXPECTED_CHECK maps each REJECT case to the one check its registered basis
# names; it was written from the registered basis text in EXPECTATIONS.json before this script was first run.
# Pass condition: controls fail no check; every REJECT case fails exactly its expected check and nothing else.
# Usage: python3 -I tools/vci1-crosscheck.py <corpusDir>   (needs the 'cryptography' package)
import base64, json, os, sys
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

EXPECTED_CHECK = {
    "P-01": "ALG_ALLOWED", "P-02": "ALG_ALLOWED", "P-03": "TYP", "P-04": "KEY_HEADER", "P-05": "KEY_HEADER", "P-06": "AUD",
    "P-07": "AUD", "P-08": "IAT_PRESENT", "P-09": "NONCE", "P-10": "NONCE", "P-11": "SIGNATURE", "P-12": "ALG_ALLOWED",
    "P-13": "ISS", "P-14": "PROOFS_NONEMPTY", "P-15": "PROOFS_ONE_TYPE", "P-16": "NONCE", "P-17": "IAT_WINDOW",
}

def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def check_proof(jwt, ctx, ref, failed):
    h_s, p_s, s_s = (jwt.split(".") + ["", ""])[:3]
    h, p = json.loads(b64d(h_s)), json.loads(b64d(p_s))
    alg = h.get("alg")
    if alg not in ctx["proofSigningAlgValuesSupported"]:
        failed.add("ALG_ALLOWED")
    if h.get("typ") != "openid4vci-proof+jwt":
        failed.add("TYP")
    if sum(1 for k in ("kid", "jwk", "x5c") if k in h) != 1:
        failed.add("KEY_HEADER")
    if p.get("aud") != ctx["credentialIssuerIdentifier"]:
        failed.add("AUD")
    if not isinstance(p.get("iat"), int):
        failed.add("IAT_PRESENT")
    elif not (ref - 300 <= p["iat"] <= ref + 60):
        failed.add("IAT_WINDOW")
    if p.get("nonce") != ctx["issuedCNonce"]:
        failed.add("NONCE")
    if "iss" in p and p["iss"] != ctx["clientId"]:
        failed.add("ISS")
    if alg == "ES256" and isinstance(h.get("jwk"), dict):
        jwk = h["jwk"]
        try:
            pub = ec.EllipticCurvePublicNumbers(int.from_bytes(b64d(jwk["x"]), "big"), int.from_bytes(b64d(jwk["y"]), "big"), ec.SECP256R1()).public_key()
            sig = b64d(s_s)
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            pub.verify(der, f"{h_s}.{p_s}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError, KeyError):
            failed.add("SIGNATURE")

def check_case(req, ctx):
    failed = set()
    ref = int(datetime.strptime(ctx["referenceTimeUtc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    proofs = req.get("proofs")
    if not isinstance(proofs, dict) or len(proofs) != 1:
        failed.add("PROOFS_ONE_TYPE")
        jwts = proofs.get("jwt", []) if isinstance(proofs, dict) else []
    else:
        jwts = proofs.get("jwt")
        if not isinstance(jwts, list):
            failed.add("PROOFS_ONE_TYPE"); jwts = []
    if isinstance(proofs, dict) and "jwt" in proofs and isinstance(proofs["jwt"], list) and len(proofs["jwt"]) == 0:
        failed.add("PROOFS_NONEMPTY")
    for j in jwts:
        check_proof(j, ctx, ref, failed)
    return sorted(failed)

def main():
    corpus = sys.argv[1]
    ctx = json.load(open(os.path.join(corpus, "context.json")))
    exps = json.load(open(os.path.join(corpus, "EXPECTATIONS.json")))["cases"]
    rows, ok = [], True
    for c in sorted(exps, key=lambda c: c["caseId"]):
        cid, exp = c["caseId"], c["expected"]
        failed = check_case(json.load(open(os.path.join(corpus, "inputs", f"{cid}.json"))), ctx)
        want = [] if exp == "ACCEPT" else [EXPECTED_CHECK[cid]]
        verdict = "OK" if failed == want else "FAIL"
        ok &= verdict == "OK"
        rows.append({"caseId": cid, "expected": exp, "failedChecks": failed, "expectedChecks": want, "verdict": verdict})
    print(json.dumps({"schema": "bb-vci1-crosscheck-1", "allOk": ok, "rows": rows}, indent=2))
    sys.exit(0 if ok else 1)

main()
