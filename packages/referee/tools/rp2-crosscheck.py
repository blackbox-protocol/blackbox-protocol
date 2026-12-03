# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. Satisfiability cross-check for BBP-WRPRC-CORPUS-v1, BBP-WRP-IDENTIFIER-CORPUS-v1 and
# BBP-RP-ACCESS-CERT-NP-CORPUS-v1 (standing clearance step). Written independently of tools/rp2-generate.mjs, in Python, from
# CF12-RP2-P1, ETSI TS 119 475 V1.2.1, TS 119 411-8 V1.1.1 and the TS 119 182-1 clauses in SPEC-CHECK-1.
# EXPECTED maps each REJECT case to the one check its registered basis names (prereg-rp2, d8afab2).
# A check needing an earlier element (x5c before chain and signature; certificatePolicies; serialNumber before its prefix) is counted
# under the earlier one only.
# Usage: python tools/rp2-crosscheck.py <corpus-root>
import base64, json, os, sys
from datetime import datetime, timezone
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

A2 = {"https://uri.etsi.org/19475/Entitlement/" + n for n in ["Service_Provider", "QEAA_Provider", "Non_Q_EAA_Provider", "PUB_EAA_Provider", "PID_Provider",
      "QCert_for_ESeal_Provider", "QCert_for_ESig_Provider", "rQSealCDs_Provider", "rQSigCDs_Provider", "ESig_ESeal_Creation_Provider"]}  # TS 119 475 A.2.1-A.2.10 (text lines 1857-1924)
LEGAL_PREFIX = {"EOR", "LEI", "NTR", "VAT", "EXC"}
NATURAL_PREFIX = {"TIN"}
EXPECTED = {
    "wrprc-v1": {"RC-01": "TYP", "RC-02": "X5C", "RC-03": "ENTITLEMENT_A2", "RC-04": "ENTITLEMENT_A2", "RC-05": "POLICY_ID", "RC-06": "EXP_12_MONTHS",
                 "RC-07": "SUB_SEMANTIC_PREFIX", "RC-08": "SIGNATURE", "RC-09": "CHAIN_TO_ANCHOR", "RC-10": "JADES_IAT", "RC-11": "JADES_NO_X5T"},
    "wrp-identifier-v1": {"ID-01": "ENTITLEMENT_IN_A2", "ID-02": "ENTITLEMENT_IN_A2", "ID-03": "LEGAL_PREFIX_TABLE2", "ID-04": "NATURAL_PREFIX_TABLE4", "ID-05": "POLICY_OID"},
    "rp-access-cert-np-v1": {"NP-01": "POLICY_IDENTIFIER", "NP-02": "SERIAL_NUMBER", "NP-03": "SERIAL_PREFIX_TABLE4", "NP-04": "GIVEN_NAME", "NP-05": "SURNAME", "NP-06": "CHAIN_TO_ACCESS_CA"},
}

def b64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def plus_months(ts, m):
    d = datetime.fromtimestamp(ts, timezone.utc)
    y, mo = divmod(d.month - 1 + m, 12)
    return d.replace(year=d.year + y, month=mo + 1).timestamp()

def wrprc(tok, ctx):
    f = set()
    h_s, p_s, s_s = tok.split(".")
    h, p = json.loads(b64u(h_s)), json.loads(b64u(p_s))
    if h.get("typ") != "rc-wrp+jwt": f.add("TYP")
    if "x5t" in h: f.add("JADES_NO_X5T")
    if "iat" not in h: f.add("JADES_IAT")
    if "x5c" not in h: f.add("X5C")
    else:
        anchor = x509.load_pem_x509_certificate(ctx["providerAnchorPem"].encode())
        leaf = x509.load_der_x509_certificate(base64.b64decode(h["x5c"][0]))
        try: leaf.verify_directly_issued_by(anchor)
        except Exception: f.add("CHAIN_TO_ANCHOR")
        sig = b64u(s_s)
        try: leaf.public_key().verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), f"{h_s}.{p_s}".encode(), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature: f.add("SIGNATURE")
    if not any(e in A2 for e in p.get("entitlements", [])): f.add("ENTITLEMENT_A2")
    if "policy_id" not in p: f.add("POLICY_ID")
    if "exp" in p and p["exp"] > plus_months(p["iat"], 12): f.add("EXP_12_MONTHS")
    prefixes = NATURAL_PREFIX if "sub_gn" in p else LEGAL_PREFIX
    if str(p.get("sub", ""))[:3] not in prefixes: f.add("SUB_SEMANTIC_PREFIX")
    return f

def ident(raw, ctx):
    o = json.loads(raw); k, v = o["kind"], o["value"]; f = set()
    if k == "entitlement" and v not in A2: f.add("ENTITLEMENT_IN_A2")
    if k == "legal-semantic-identifier" and v[:3] not in LEGAL_PREFIX: f.add("LEGAL_PREFIX_TABLE2")
    if k == "natural-semantic-identifier" and v[:3] not in NATURAL_PREFIX: f.add("NATURAL_PREFIX_TABLE4")
    if k == "wrprc-policy-oid" and v != "0.4.0.19475.3.1": f.add("POLICY_OID")
    return f

def np_cert(raw, ctx):
    c = x509.load_pem_x509_certificate(raw.encode()); f = set()
    anchor = x509.load_pem_x509_certificate(ctx["accessCaPem"].encode())
    try: c.verify_directly_issued_by(anchor)
    except Exception: f.add("CHAIN_TO_ACCESS_CA")
    try: c.extensions.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES)
    except x509.ExtensionNotFound: f.add("POLICY_IDENTIFIER")
    sn = c.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    if not sn: f.add("SERIAL_NUMBER")
    elif sn[0].value[:3] not in NATURAL_PREFIX: f.add("SERIAL_PREFIX_TABLE4")
    if not c.subject.get_attributes_for_oid(NameOID.GIVEN_NAME): f.add("GIVEN_NAME")
    if not c.subject.get_attributes_for_oid(NameOID.SURNAME): f.add("SURNAME")
    return f

def main(root):
    allok = True
    for d, fn in [("wrprc-v1", wrprc), ("wrp-identifier-v1", ident), ("rp-access-cert-np-v1", np_cert)]:
        base = os.path.join(root, d)
        ctx = json.load(open(os.path.join(base, "context.json")))
        for c in json.load(open(os.path.join(base, "CORPUS.json")))["cases"]:
            got = fn(open(os.path.join(base, c["input"])).read().strip(), ctx)
            want = {EXPECTED[d][c["caseId"]]} if c["caseId"] in EXPECTED[d] else set()
            ok = got == want; allok &= ok
            print(f'{d} {c["caseId"]}: failed={sorted(got)} expected={sorted(want)} {"OK" if ok else "MISMATCH"}')
    print("allOk", allok)
    sys.exit(0 if allok else 1)

main(sys.argv[1])
