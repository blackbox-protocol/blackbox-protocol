# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-SDJWT-KB-CORPUS-v4 independent cross-check (Python cryptography, pinned venv). Written from
# CF3-KB-P4 and RFC 9901 7.1 / 7.3, not from kb4-generate.mjs. The issuer key is taken from the issuer JWT's jwk header (self-asserted).
# Satisfiability: controls fail no check; every REJECT fails exactly its registered checks (dependency rule in EXPECTATIONS.json).
# usage: python -I kb4-crosscheck.py <corpus-dir> <EXPECTATIONS.json>
import base64, hashlib, json, os, sys
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

def b64d(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
CURVES = {"P-256": (ec.SECP256R1(), hashes.SHA256(), 32, "ES256"), "P-384": (ec.SECP384R1(), hashes.SHA384(), 48, "ES384")}

def ec_key(jwk):
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") not in CURVES or not isinstance(jwk.get("x"), str) or not isinstance(jwk.get("y"), str):
        return None
    try:
        return ec.EllipticCurvePublicNumbers(int.from_bytes(b64d(jwk["x"]), "big"), int.from_bytes(b64d(jwk["y"]), "big"), CURVES[jwk["crv"]][0]).public_key()
    except ValueError:
        return None

def ec_ok(jwk, si, sig):
    k = ec_key(jwk); n = CURVES[jwk["crv"]][2]
    try:
        k.verify(encode_dss_signature(int.from_bytes(sig[:n], "big"), int.from_bytes(sig[n:], "big")), si, ec.ECDSA(CURVES[jwk["crv"]][1])); return True
    except Exception:
        return False

def check(token, ctx):
    f = []
    parts = token.split("~"); ij, discs, kb = parts[0], parts[1:-1], parts[-1]
    h, p, s = ij.split("."); hdr = json.loads(b64d(h)); pl = json.loads(b64d(p))
    if hdr.get("typ") != "dc+sd-jwt" or not isinstance(pl.get("vct"), str): f.append("VC_PROFILE")
    ik = hdr.get("jwk")
    if ec_key(ik) is None and "x5c" not in hdr: f.append("ISSUER_KEY_FROM_HEADER")
    elif hdr.get("alg") != "ES256" or not ec_ok(ik, f"{h}.{p}".encode(), b64d(s)): f.append("ISSUER_SIGNATURE")
    for d in discs:
        if b64e(hashlib.sha256(d.encode()).digest()) not in pl.get("_sd", []): f.append("DISCLOSURE_DIGEST")
    if kb == "": f.append("KB_REQUIRED"); return f
    kh_s, kp_s, ks_s = (kb.split(".") + ["", ""])[:3]
    kh, kp = json.loads(b64d(kh_s)), json.loads(b64d(kp_s))
    cnf = pl.get("cnf"); jwk = cnf.get("jwk") if isinstance(cnf, dict) else None
    usable = ec_key(jwk) is not None
    if not usable: f.append("KB_KEY_FROM_CNF")
    if kh.get("alg") == "none" or ks_s == "": f.append("KB_ALG_NONE")
    elif usable:
        if jwk["crv"] != "P-256" or kh.get("alg") != "ES256": f.append("KB_KEY_TYPE")
        if kh.get("alg") != CURVES[jwk["crv"]][3] or not ec_ok(jwk, f"{kh_s}.{kp_s}".encode(), b64d(ks_s)): f.append("KB_SIGNATURE")
    if kh.get("typ") != "kb+jwt": f.append("KB_TYP")
    if kp.get("nonce") != ctx["nonce"]: f.append("KB_NONCE")
    if kp.get("aud") != ctx["aud"]: f.append("KB_AUDIENCE")
    ref = int(datetime.strptime(ctx["referenceTimeUtc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    if not isinstance(kp.get("iat"), int) or abs(kp["iat"] - ref) > 300: f.append("KB_IAT_WINDOW")
    presented = token[: len(token) - len(kb)]
    if kp.get("sd_hash") != b64e(hashlib.sha256(presented.encode()).digest()): f.append("KB_SD_HASH")
    return f

corpus, exp_path = sys.argv[1], sys.argv[2]
ctx = json.load(open(os.path.join(corpus, "context.json")))
exp = json.load(open(exp_path, encoding="utf-8"))["cases"]
bad = 0
for c in exp:
    tok = open(os.path.join(corpus, "inputs", f"{c['caseId']}.txt")).read().strip()
    got = sorted(set(check(tok, ctx))); want = sorted(c["checks"])
    ok = got == want
    if not ok: bad += 1
    print(f"{c['caseId']}: expected {c['expected']} {want} | failing {got} | {'OK' if ok else 'MISMATCH'}")
print(f"crosscheck: {len(exp) - bad}/{len(exp)} as registered")
sys.exit(1 if bad else 0)
