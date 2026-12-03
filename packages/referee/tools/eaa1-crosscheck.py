# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. Satisfiability cross-check for BBP-QEAA-, BBP-PUBEAA- and BBP-EAA-SDJWTVC-CORPUS-v1 (standing clearance step).
# Written independently of tools/eaa1-generate.mjs, in Python (cryptography x509 + its own DER reader for qcStatements), from CF13-EAA-P1,
# ETSI TS 119 472-1 V1.2.1 clause 5 and EN 319 412-5 V2.6.1. EXPECTED maps each REJECT to the one check its registered basis names (28df2b3).
# Dependency rules: no x5c -> chain, signature and qcStatement checks not evaluated; no status -> member checks not evaluated.
# Usage: python tools/eaa1-crosscheck.py <corpus-root>
import base64, hashlib, json, os, sys
from datetime import datetime, timezone
from cryptography import x509
from cryptography.x509.oid import ObjectIdentifier
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

QC_STATEMENTS = ObjectIdentifier("1.3.6.1.5.5.7.1.3")
QC_COMPLIANCE, QC_TYPE = "0.4.0.1862.1.1", "0.4.0.1862.1.6"
ESIGN, ESEAL = QC_TYPE + ".1", QC_TYPE + ".2"
EXPECTED = {
    "qeaa-sdjwtvc-v1": {"QEAA-01": "CATEGORY_PRESENT", "QEAA-02": "CATEGORY_VALUE", "QEAA-03": "HEADER_X5U", "QEAA-04": "HEADER_X5T_S256", "QEAA-05": "QUALIFIED_CERT",
                        "QEAA-06": "QUALIFIED_SIG_OR_SEAL", "QEAA-07": "NBF", "QEAA-08": "EXP", "QEAA-09": "STATUS_OR_SHORTLIVED", "QEAA-10": "STATUS_MEMBERS", "QEAA-11": "TRUST_ANCHOR"},
    "pubeaa-sdjwtvc-v1": {"PUB-01": "CATEGORY_PRESENT", "PUB-02": "CATEGORY_VALUE", "PUB-03": "HEADER_X5U", "PUB-04": "QUALIFIED_CERT", "PUB-05": "STATUS_OR_SHORTLIVED", "PUB-06": "TRUST_ANCHOR"},
    "eaa-sdjwtvc-v1": {"EAA-01": "NO_CATEGORY", "EAA-02": "NBF", "EAA-03": "EXP", "EAA-04": "STATUS_MEMBERS", "EAA-05": "STATUS_MEMBERS", "EAA-06": "SIGNATURE"},
}
CLASS = {"qeaa-sdjwtvc-v1": "qeaa", "pubeaa-sdjwtvc-v1": "pub", "eaa-sdjwtvc-v1": "eaa"}

def b64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def der_items(buf):
    i, out = 0, []
    while i < len(buf):
        tag = buf[i]; ln = buf[i + 1]; i += 2
        if ln & 0x80:
            n = ln & 0x7F; ln = int.from_bytes(buf[i:i + n], "big"); i += n
        out.append((tag, buf[i:i + ln])); i += ln
    return out

def oid_str(b):
    first = b[0]; parts = [first // 40, first % 40]; v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80: parts.append(v); v = 0
    return ".".join(map(str, parts))

def qc_info(cert):
    try: raw = cert.extensions.get_extension_for_oid(QC_STATEMENTS).value.value
    except x509.ExtensionNotFound: return set(), set()
    ids, types = set(), set()
    for _, stmt in der_items(der_items(raw)[0][1]):
        parts = der_items(stmt)
        sid = oid_str(parts[0][1]); ids.add(sid)
        if sid == QC_TYPE and len(parts) > 1:
            for _, t in der_items(parts[1][1]): types.add(oid_str(t))
    return ids, types

def checks(tok, ctx, cls):
    f = set()
    h_s, p_s, s_s = tok.split("~")[0].split(".")
    h, p = json.loads(b64u(h_s)), json.loads(b64u(p_s))
    anchor = x509.load_pem_x509_certificate(ctx["trustAnchorPem"].encode())
    ref = datetime(2026, 6, 1, tzinfo=timezone.utc).timestamp()
    if cls == "eaa":
        if "category" in p: f.add("NO_CATEGORY")
    else:
        if "category" not in p: f.add("CATEGORY_PRESENT")
        elif p["category"] != ("urn:etsi:esi:eaa:eu:qualified" if cls == "qeaa" else "urn:etsi:esi:eaa:eu:pub"): f.add("CATEGORY_VALUE")
        if "x5u" not in h: f.add("HEADER_X5U")
        if "x5t#S256" not in h: f.add("HEADER_X5T_S256")
    if "nbf" not in p: f.add("NBF")
    if "exp" not in p: f.add("EXP")
    st = p.get("status")
    if st is None:
        if cls != "eaa" and "shortLived" not in p: f.add("STATUS_OR_SHORTLIVED")
    else:
        ok = isinstance(st, dict) and isinstance(st.get("type"), str) and isinstance(st.get("purpose"), str) and isinstance(st.get("index"), int) and not isinstance(st.get("index"), bool) and isinstance(st.get("uri"), str)
        if not ok: f.add("STATUS_MEMBERS")
    leaf = x509.load_der_x509_certificate(base64.b64decode(h["x5c"][0]))
    try: leaf.verify_directly_issued_by(anchor)
    except Exception: f.add("TRUST_ANCHOR")
    if not all(c.not_valid_before_utc.timestamp() <= ref <= c.not_valid_after_utc.timestamp() for c in (leaf, anchor)): f.add("CERT_VALIDITY")
    if "x5t#S256" in h and h["x5t#S256"] != b64e(hashlib.sha256(leaf.public_bytes(__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER)).digest()): f.add("X5T_MISMATCH")
    sig = b64u(s_s)
    try: leaf.public_key().verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), f"{h_s}.{p_s}".encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature: f.add("SIGNATURE")
    if cls != "eaa":
        ids, types = qc_info(leaf)
        if QC_COMPLIANCE not in ids: f.add("QUALIFIED_CERT")
        elif not (types & {ESIGN, ESEAL}): f.add("QUALIFIED_SIG_OR_SEAL")
    return f

def main(root):
    allok = True
    for d in ["qeaa-sdjwtvc-v1", "pubeaa-sdjwtvc-v1", "eaa-sdjwtvc-v1"]:
        base = os.path.join(root, d); ctx = json.load(open(os.path.join(base, "context.json")))
        for c in json.load(open(os.path.join(base, "CORPUS.json")))["cases"]:
            got = checks(open(os.path.join(base, c["input"])).read().strip(), ctx, CLASS[d])
            want = {EXPECTED[d][c["caseId"]]} if c["caseId"] in EXPECTED[d] else set()
            ok = got == want; allok &= ok
            print(f'{d} {c["caseId"]}: failed={sorted(got)} expected={sorted(want)} {"OK" if ok else "MISMATCH"}')
    print("allOk", allok)
    sys.exit(0 if allok else 1)

main(sys.argv[1])
