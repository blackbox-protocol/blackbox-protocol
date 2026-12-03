# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-HAIP-SDJWTVC-CORPUS-v2 satisfiability cross-check (standing clearance step).
# Written independently of tools/haip1-generate.mjs, in a different language, from CF9-HAIP-P1 and HAIP 1.0 (pinned).
# EXPECTED_CHECK maps each REJECT case to the one check its registered basis names (EXPECTATIONS.json, dc8223f). v2 adds CERT_VALIDITY: every certificate in the path, anchor included, must be valid at the reference time.
# A check that cannot be evaluated because an earlier registered check already failed (no x5c -> no chain or signature;
# no cnf.jwk -> no KB signature) is counted under that earlier check, as stated in the profile.
# Pass condition: controls fail no check; every REJECT case fails exactly its expected check.
# Usage: python -I tools/haip1-crosscheck.py <corpusDir>
import base64, hashlib, json, os, sys
from datetime import datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

EXPECTED_CHECK = {"H-01": "KB_PRESENT_WHEN_BOUND", "H-02": "ISSUER_X5C_REQUIRED", "H-03": "ISSUER_CHAIN_TO_ANCHOR", "H-04": "ISSUER_CHAIN_TO_ANCHOR",
                  "H-05": "ISSUER_SIGNATURE", "H-06": "KB_SIGNATURE", "H-07": "X5C_NO_TRUST_ANCHOR", "H-08": "CNF_JWK", "H-09": "STATUS_LIST_MEMBER"}

def b64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def es256_ok(pub, signing_input, sig):
    if len(sig) != 64: return False
    try:
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False

def jwk_pub(j):
    return ec.EllipticCurvePublicNumbers(int.from_bytes(b64u(j["x"]), "big"), int.from_bytes(b64u(j["y"]), "big"), ec.SECP256R1()).public_key()

def checks(token, ctx, anchor):
    failed = set()
    parts = token.split("~")
    kb = parts[-1]; sd_part = "~".join(parts[:-1]) + "~"
    h_s, p_s, s_s = parts[0].split(".")
    h, p = json.loads(b64u(h_s)), json.loads(b64u(p_s))
    leaf = None
    if "x5c" not in h:
        failed.add("ISSUER_X5C_REQUIRED")
    else:
        chain = [x509.load_der_x509_certificate(base64.b64decode(c)) for c in h["x5c"]]
        if any(c.fingerprint(hashes.SHA256()) == anchor.fingerprint(hashes.SHA256()) for c in chain):
            failed.add("X5C_NO_TRUST_ANCHOR")
            chain = [c for c in chain if c.fingerprint(hashes.SHA256()) != anchor.fingerprint(hashes.SHA256())]
        ref = datetime.fromisoformat(ctx["referenceTimeUtc"].replace("Z", "+00:00"))
        if any(not (x.not_valid_before_utc <= ref <= x.not_valid_after_utc) for x in chain + [anchor]): failed.add("CERT_VALIDITY")
        ok = True
        for i, c in enumerate(chain):
            up = chain[i + 1] if i + 1 < len(chain) else anchor
            try: c.verify_directly_issued_by(up)
            except Exception: ok = False
        if not ok: failed.add("ISSUER_CHAIN_TO_ANCHOR")
        leaf = chain[0]
        if not es256_ok(leaf.public_key(), f"{h_s}.{p_s}".encode(), b64u(s_s)): failed.add("ISSUER_SIGNATURE")
    disclosures = parts[1:-1]
    for d in disclosures:
        if b64e(hashlib.sha256(d.encode()).digest()) not in p.get("_sd", []): failed.add("DIGEST")
    if "status" in p and "status_list" not in p["status"]: failed.add("STATUS_LIST_MEMBER")
    if "cnf" in p:
        if kb == "": failed.add("KB_PRESENT_WHEN_BOUND")
        elif "jwk" not in p["cnf"]: failed.add("CNF_JWK")
        else:
            kh, kp, ks = kb.split(".")
            if not es256_ok(jwk_pub(p["cnf"]["jwk"]), f"{kh}.{kp}".encode(), b64u(ks)): failed.add("KB_SIGNATURE")
            kpl = json.loads(b64u(kp))
            if kpl.get("nonce") != ctx["nonce"] or kpl.get("aud") != ctx["aud"] or kpl.get("sd_hash") != b64e(hashlib.sha256(sd_part.encode()).digest()):
                failed.add("KB_CLAIMS")
    return failed

def main(d):
    ctx = json.load(open(os.path.join(d, "context.json")))
    anchor = x509.load_pem_x509_certificate(ctx["trustAnchorPem"].encode())
    corpus = json.load(open(os.path.join(d, "CORPUS.json")))
    allok = True
    for c in corpus["cases"]:
        f = checks(open(os.path.join(d, c["input"])).read(), ctx, anchor)
        want = set() if c["caseId"] not in EXPECTED_CHECK else {EXPECTED_CHECK[c["caseId"]]}
        ok = f == want
        allok &= ok
        print(f'{c["caseId"]}: failed={sorted(f)} expected={sorted(want)} {"OK" if ok else "MISMATCH"}')
    print("allOk", allok)
    sys.exit(0 if allok else 1)

main(sys.argv[1])
