# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-SDJWTVC-X5C-CORPUS-v1 independent cross-check (Python cryptography, pinned venv). Written from
# CF17-X5C-P1, draft-ietf-oauth-sd-jwt-vc-27 2.5, RFC 7515 4.1.6, RFC 5280 6.1 and RFC 7518 3.4, not from xk1-generate.mjs.
# Every check is evaluated at both ends of the invariance window; a check must give the same answer at both.
# usage: python -I xk1-crosscheck.py <corpus-dir> <EXPECTATIONS.json>
import base64, hashlib, json, os, sys
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

def b64d(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def verify_cert_sig(child, issuer):
    k = issuer.public_key()
    try:
        if isinstance(k, ec.EllipticCurvePublicKey): k.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        else: return False
        return True
    except Exception: return False

def is_ca(c):
    try: return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound: return False

def check(token, root, window):
    f = []
    ij = token.split("~")[0]; h, p, s = ij.split(".")
    hdr = json.loads(b64d(h)); si = f"{h}.{p}".encode(); sig = b64d(s)
    if "x5c" not in hdr: return ["ISSUER_KEY_DISCOVERY"]
    try: chain = [x509.load_der_x509_certificate(base64.b64decode(c)) for c in hdr["x5c"]]
    except Exception: return ["X5C_PARSE"]
    for i in range(len(chain) - 1):
        if chain[i].issuer != chain[i + 1].subject: return ["X5C_ORDER"]
    path = chain + [root]
    linked = all(path[i].issuer == path[i + 1].subject and verify_cert_sig(path[i], path[i + 1]) for i in range(len(path) - 1))
    if not linked: return ["ISSUER_X5C_CHAIN"]
    for c in chain[1:]:
        if not is_ca(c): f.append("X5C_CA_CONSTRAINT")
    for t in window:
        for c in path:
            if not (c.not_valid_before_utc <= t <= c.not_valid_after_utc):
                if "X5C_VALIDITY" not in f: f.append("X5C_VALIDITY")
    k = chain[0].public_key(); alg = hdr.get("alg")
    p256 = isinstance(k, ec.EllipticCurvePublicKey) and k.curve.name == "secp256r1"
    if not (p256 and alg == "ES256"):
        if alg == "ES256" or (alg == "ES384" and isinstance(k, ec.EllipticCurvePublicKey) and k.curve.name == "secp384r1") or (alg == "RS256" and isinstance(k, rsa.RSAPublicKey)) or (alg == "EdDSA" and isinstance(k, ed25519.Ed25519PublicKey)):
            f.append("KEY_TYPE"); return f
        f.append("ALG_KEY_MATCH"); return f
    try: k.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), si, ec.ECDSA(hashes.SHA256()))
    except Exception: f.append("ISSUER_SIGNATURE")
    pl = json.loads(b64d(p))
    for d in [x for x in token.split("~")[1:] if x]:
        if b64e(hashlib.sha256(d.encode()).digest()) not in pl.get("_sd", []): f.append("DISCLOSURE_DIGEST")
    return f

corpus, exp_path = sys.argv[1], sys.argv[2]
ctx = json.load(open(os.path.join(corpus, "context.json"), encoding="utf-8"))
root = x509.load_pem_x509_certificate(ctx["rootPem"].encode())
w = [datetime.strptime(x, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) for x in ctx["invarianceWindow"]]
window = [w[0], datetime.fromtimestamp(w[1].timestamp() - 1, tz=timezone.utc)]  # the window is half-open: its last second
exp = json.load(open(exp_path, encoding="utf-8"))["cases"]
bad = 0
for c in exp:
    tok = open(os.path.join(corpus, "inputs", f"{c['caseId']}.txt"), encoding="ascii").read().strip()
    got = sorted(set(check(tok, root, window))); want = sorted(c["checks"])
    ok = got == want; bad += 0 if ok else 1
    print(f"{c['caseId']}: expected {c['expected']} {want} | failing {got} | {'OK' if ok else 'MISMATCH'}")
print(f"crosscheck: {len(exp) - bad}/{len(exp)} as registered (window ends {window[0].isoformat()} and {window[1].isoformat()})")
sys.exit(1 if bad else 0)
