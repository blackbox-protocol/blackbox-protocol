# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-OID4VP-KB-BINDING-CORPUS-v1 independent cross-check (same author, different implementation: Python
# cryptography 48.0.0 in venv <local build folder>\eu-launch\mdoc1-venv). Checks per case: ISSUER_SIG, KB_SIG (under cnf), KB_TYP, SD_HASH (all must
# hold on every case: they are not varied), NONCE, and AUD_FULL_CLIENT_ID (redirect) or AUD_ORIGIN_DC_API (dc_api). Satisfiability:
# controls pass every check; each REJECT fails exactly its registered check.
# usage: python vp2-crosscheck.py <corpus-dir> <EXPECTATIONS.json>
import base64, hashlib, json, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

corpus, exp_path = sys.argv[1], sys.argv[2]
rows = json.load(open(f"{corpus}/CORPUS.json", encoding="utf-8"))["cases"]
exp = {c["caseId"]: c for c in json.load(open(exp_path, encoding="utf-8"))["cases"]}
issuer_jwk = json.load(open(f"{corpus}/keys.public.json", encoding="utf-8"))["issuer"]

def b64d(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def key(jwk): return ec.EllipticCurvePublicNumbers(int.from_bytes(b64d(jwk["x"]), "big"), int.from_bytes(b64d(jwk["y"]), "big"), ec.SECP256R1()).public_key()
def vjws(tok, jwk):
    h, p, s = tok.split("."); sig = b64d(s)
    try:
        key(jwk).verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False

ALL = ["ISSUER_SIG", "KB_SIG", "KB_TYP", "SD_HASH", "NONCE", "AUD_FULL_CLIENT_ID", "AUD_ORIGIN_DC_API"]
bad = 0
for row in rows:
    tok = open(f"{corpus}/{row['input']}", encoding="ascii").read().strip()
    ctx = json.load(open(f"{corpus}/{row['context']}", encoding="utf-8"))
    parts = tok.split("~"); kb = parts[-1]; cred = parts[0]; sd = "~".join(parts[:-1]) + "~"
    cp = json.loads(b64d(cred.split(".")[1])); kh = json.loads(b64d(kb.split(".")[0])); kp = json.loads(b64d(kb.split(".")[1]))
    r = {"ISSUER_SIG": vjws(cred, issuer_jwk), "KB_SIG": vjws(kb, cp["cnf"]["jwk"]), "KB_TYP": kh.get("typ") == "kb+jwt",
         "SD_HASH": kp.get("sd_hash") == b64e(hashlib.sha256(sd.encode("ascii")).digest()), "NONCE": kp.get("nonce") == ctx["nonce"]}
    if ctx["channel"] == "redirect": r["AUD_FULL_CLIENT_ID"] = isinstance(kp.get("aud"), str) and kp["aud"] == ctx["clientId"]
    else: r["AUD_ORIGIN_DC_API"] = isinstance(kp.get("aud"), str) and kp["aud"] == "origin:" + ctx["origin"]
    failing = [k for k in ALL if r.get(k) is False]
    e = exp[row["caseId"]]; want = [] if e["expected"] == "ACCEPT" else [e["check"]]
    ok = failing == want
    if not ok: bad += 1
    print(f"{row['caseId']}: expected {e['expected']} {want} | failing {failing} | {'OK' if ok else 'MISMATCH'}")
print(f"crosscheck: {len(rows) - bad}/{len(rows)} as registered")
sys.exit(1 if bad else 0)
# Erratum (published copy, Owner decisions 1 Dec 2026). This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `ab41dc3950e90875f69919c613cb25cd6ef084fd1e2a25f2d6155bf78f657cf9`. No receipt or evidence file is altered.
