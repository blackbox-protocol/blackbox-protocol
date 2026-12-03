# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-PID-SDJWTVC-CORPUS-v1 satisfiability cross-check (standing clearance step).
# Written independently of tools/pid1-generate.mjs, in a different language, from CF10-PID-P1 and the pinned PID Rulebook.
# EXPECTED_CHECK maps each REJECT case to the one check its registered basis names (EXPECTATIONS.json, 0f5f42e).
# A presence failure is not also counted as a format failure of the same claim.
# Usage: python tools/pid1-crosscheck.py <corpusDir>
import base64, hashlib, json, os, re, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

EXPECTED_CHECK = {"PID-01": "VCT_PID_NAMESPACE", "PID-02": "MANDATORY_FAMILY_NAME", "PID-03": "MANDATORY_BIRTHDATE", "PID-04": "MANDATORY_NATIONALITIES",
                  "PID-05": "MANDATORY_PLACE_OF_BIRTH", "PID-06": "PLACE_OF_BIRTH_MEMBER", "PID-07": "BIRTHDATE_FORMAT", "PID-08": "NATIONALITIES_ARRAY",
                  "PID-09": "MANDATORY_ISSUING_AUTHORITY", "PID-10": "MANDATORY_ISSUING_COUNTRY", "PID-11": "MANDATORY_GIVEN_NAME", "PID-12": "SEX_NUMBER", "PID-13": "ALL_CLAIMS_SD"}
PLAIN_OK = {"iss", "iat", "exp", "nbf", "vct", "cnf", "status", "_sd", "_sd_alg"}

def b64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def checks(token, jwk):
    failed = set()
    parts = token.split("~")
    h_s, p_s, s_s = parts[0].split(".")
    pub = ec.EllipticCurvePublicNumbers(int.from_bytes(b64u(jwk["x"]), "big"), int.from_bytes(b64u(jwk["y"]), "big"), ec.SECP256R1()).public_key()
    sig = b64u(s_s)
    try:
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), f"{h_s}.{p_s}".encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        failed.add("ISSUER_SIGNATURE")
    payload = json.loads(b64u(p_s))
    table = {b64e(hashlib.sha256(d.encode()).digest()): json.loads(b64u(d)) for d in parts[1:] if d}
    def resolve(v):
        if isinstance(v, list):
            out = []
            for e in v:
                if isinstance(e, dict) and "..." in e:
                    if e["..."] in table: out.append(resolve(table[e["..."]][1]))
                else: out.append(resolve(e))
            return out
        if isinstance(v, dict):
            o = {k: resolve(x) for k, x in v.items() if k not in ("_sd", "_sd_alg")}
            for d in v.get("_sd", []):
                if d in table: o[table[d][1]] = resolve(table[d][2])
            return o
        return v
    c = resolve(payload)
    if any(k not in PLAIN_OK for k in payload): failed.add("ALL_CLAIMS_SD")
    if not str(c.get("vct", "")).startswith("urn:eudi:pid:"): failed.add("VCT_PID_NAMESPACE")
    for claim, chk in [("family_name", "MANDATORY_FAMILY_NAME"), ("given_name", "MANDATORY_GIVEN_NAME"), ("birthdate", "MANDATORY_BIRTHDATE"), ("place_of_birth", "MANDATORY_PLACE_OF_BIRTH"),
                       ("nationalities", "MANDATORY_NATIONALITIES"), ("issuing_authority", "MANDATORY_ISSUING_AUTHORITY"), ("issuing_country", "MANDATORY_ISSUING_COUNTRY")]:
        if claim not in c: failed.add(chk)
    if "birthdate" in c and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(c["birthdate"])): failed.add("BIRTHDATE_FORMAT")
    if "place_of_birth" in c and not (isinstance(c["place_of_birth"], dict) and any(k in c["place_of_birth"] for k in ("country", "region", "locality"))): failed.add("PLACE_OF_BIRTH_MEMBER")
    if "nationalities" in c and not (isinstance(c["nationalities"], list) and all(isinstance(x, str) for x in c["nationalities"])): failed.add("NATIONALITIES_ARRAY")
    if "sex" in c and not (isinstance(c["sex"], (int, float)) and not isinstance(c["sex"], bool)): failed.add("SEX_NUMBER")
    return failed

def main(d):
    ctx = json.load(open(os.path.join(d, "context.json")))
    corpus = json.load(open(os.path.join(d, "CORPUS.json")))
    allok = True
    for c in corpus["cases"]:
        f = checks(open(os.path.join(d, c["input"])).read(), ctx["issuerPublicJwk"])
        want = {EXPECTED_CHECK[c["caseId"]]} if c["caseId"] in EXPECTED_CHECK else set()
        ok = f == want
        allok &= ok
        print(f'{c["caseId"]}: failed={sorted(f)} expected={sorted(want)} {"OK" if ok else "MISMATCH"}')
    print("allOk", allok)
    sys.exit(0 if allok else 1)

main(sys.argv[1])
