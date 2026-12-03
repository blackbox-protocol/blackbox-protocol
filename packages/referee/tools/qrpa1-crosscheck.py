# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-RP-ACCESS-CERT-QUALIFIED-CORPUS-v1 satisfiability cross-check (standing clearance step).
# Written independently of tools/qrpa1-generate.mjs, in Python (cryptography x509 + its own DER reader), from CF14-QRPA-P1.
# EXPECTED maps each REJECT to the one check its registered basis names (af54775).
# Dependency rules: no qcStatements -> QC_COMPLIANCE only (type and QcSSCD checks need the extension); no QcType -> QC_TYPE_PRESENT only.
# Usage: python tools/qrpa1-crosscheck.py <corpusDir>
import json, os, sys
from datetime import datetime, timezone
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID, ObjectIdentifier

EXPECTED = {"QRP-01": "QC_COMPLIANCE", "QRP-02": "QC_TYPE_MATCHES_POLICY", "QRP-03": "QC_TYPE_PRESENT", "QRP-04": "QC_TYPE_MATCHES_POLICY", "QRP-05": "NO_QCSSCD_OUTSIDE_QSCD"}
QCSTMT = ObjectIdentifier("1.3.6.1.5.5.7.1.3")
QCP_L, QCP_N = "0.4.0.194118.1.4", "0.4.0.194118.1.3"
QCS = "0.4.0.1862.1"

def der_items(buf):
    i, out = 0, []
    while i < len(buf):
        tag, ln = buf[i], buf[i + 1]; i += 2
        if ln & 0x80: n = ln & 0x7F; ln = int.from_bytes(buf[i:i + n], "big"); i += n
        out.append((tag, buf[i:i + ln])); i += ln
    return out

def oid_str(b):
    parts = [b[0] // 40, b[0] % 40]; v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80: parts.append(v); v = 0
    return ".".join(map(str, parts))

def checks(pem, anchor, ref):
    c = x509.load_pem_x509_certificate(pem.encode()); f = set()
    try: c.verify_directly_issued_by(anchor)
    except Exception: f.add("CHAIN_TO_ACCESS_CA")
    if not (c.not_valid_before_utc <= ref <= c.not_valid_after_utc): f.add("VALIDITY")
    try: pols = [p.policy_identifier.dotted_string for p in c.extensions.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES).value]
    except x509.ExtensionNotFound: pols = []; f.add("POLICY_IDENTIFIER")
    legal = QCP_L in pols; natural = QCP_N in pols
    if legal and not c.subject.get_attributes_for_oid(ObjectIdentifier("2.5.4.97")): f.add("ORGANIZATION_IDENTIFIER")
    if natural:
        sn = c.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
        if not sn or not sn[0].value.startswith("TIN"): f.add("SERIAL_NUMBER")
        if not c.subject.get_attributes_for_oid(NameOID.GIVEN_NAME) or not c.subject.get_attributes_for_oid(NameOID.SURNAME): f.add("NATURAL_NAMES")
    try: raw = c.extensions.get_extension_for_oid(QCSTMT).value.value
    except x509.ExtensionNotFound: raw = None
    if raw is None:
        f.add("QC_COMPLIANCE"); return f
    ids, types = set(), set()
    for _, st in der_items(der_items(raw)[0][1]):
        parts = der_items(st); sid = oid_str(parts[0][1]); ids.add(sid)
        if sid == QCS + ".6" and len(parts) > 1:
            for _, t in der_items(parts[1][1]): types.add(oid_str(t))
    if QCS + ".1" not in ids: f.add("QC_COMPLIANCE")
    if QCS + ".4" in ids: f.add("NO_QCSSCD_OUTSIDE_QSCD")
    if QCS + ".6" not in ids:
        if legal: f.add("QC_TYPE_PRESENT")
    else:
        want = QCS + ".6.2" if legal else QCS + ".6.1"
        if types != {want}: f.add("QC_TYPE_MATCHES_POLICY")
    return f

def main(d):
    ctx = json.load(open(os.path.join(d, "context.json")))
    anchor = x509.load_pem_x509_certificate(ctx["accessCaPem"].encode())
    ref = datetime(2026, 6, 1, tzinfo=timezone.utc)
    allok = True
    for c in json.load(open(os.path.join(d, "CORPUS.json")))["cases"]:
        got = checks(open(os.path.join(d, c["input"])).read(), anchor, ref)
        want = {EXPECTED[c["caseId"]]} if c["caseId"] in EXPECTED else set()
        ok = got == want; allok &= ok
        print(f'{c["caseId"]}: failed={sorted(got)} expected={sorted(want)} {"OK" if ok else "MISMATCH"}')
    print("allOk", allok)
    sys.exit(0 if allok else 1)

main(sys.argv[1])
