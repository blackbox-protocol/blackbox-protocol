# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-RP-ACCESS-CERT-CORPUS-v1 satisfiability cross-check (standing clearance step).
# Written independently of tools/rpa1-generate.mjs, in Python (cryptography x509), from CF11-RPA-P1 and ETSI TS 119 411-8 V1.1.1 6.6.1.
# EXPECTED_CHECK maps each REJECT case to the one check its registered basis names (EXPECTATIONS.json, ba7eb8e).
# Usage: python tools/rpa1-crosscheck.py <corpusDir>
import json, os, sys
from datetime import datetime, timezone
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID, CertificatePoliciesOID, ObjectIdentifier

EXPECTED_CHECK = {"RPA-01": "POLICY_IDENTIFIER", "RPA-02": "ORGANIZATION_IDENTIFIER", "RPA-03": "CPS_URI", "RPA-04": "SAN_CONTACT",
                  "RPA-05": "SAN_CONTACT", "RPA-06": "CHAIN_TO_ACCESS_CA", "RPA-07": "VALIDITY"}
TEL = ObjectIdentifier("2.5.4.20")
ORG_ID = ObjectIdentifier("2.5.4.97")

def checks(pem, anchor, ref):
    c = x509.load_pem_x509_certificate(pem.encode())
    failed = set()
    try: c.verify_directly_issued_by(anchor)
    except Exception: failed.add("CHAIN_TO_ACCESS_CA")
    if not (c.not_valid_before_utc <= ref <= c.not_valid_after_utc): failed.add("VALIDITY")
    try:
        pol = c.extensions.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES).value
        if len(pol) == 0: failed.add("POLICY_IDENTIFIER")
        has_cps = any(isinstance(q, str) and q.startswith("http") for p in pol for q in (p.policy_qualifiers or []))
        if not has_cps: failed.add("CPS_URI")
    except x509.ExtensionNotFound:
        failed.add("POLICY_IDENTIFIER")
    if not c.subject.get_attributes_for_oid(ORG_ID): failed.add("ORGANIZATION_IDENTIFIER")
    try:
        san = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        ok = bool(san.get_values_for_type(x509.UniformResourceIdentifier)) or bool(san.get_values_for_type(x509.RFC822Name)) \
            or any(isinstance(g, x509.OtherName) and g.type_id == TEL for g in san)
        if not ok: failed.add("SAN_CONTACT")
    except x509.ExtensionNotFound:
        failed.add("SAN_CONTACT")
    return failed

def main(d):
    ctx = json.load(open(os.path.join(d, "context.json")))
    anchor = x509.load_pem_x509_certificate(ctx["accessCaPem"].encode())
    ref = datetime(2026, 6, 1, tzinfo=timezone.utc)
    corpus = json.load(open(os.path.join(d, "CORPUS.json")))
    allok = True
    for c in corpus["cases"]:
        f = checks(open(os.path.join(d, c["input"])).read(), anchor, ref)
        want = {EXPECTED_CHECK[c["caseId"]]} if c["caseId"] in EXPECTED_CHECK else set()
        ok = f == want
        allok &= ok
        print(f'{c["caseId"]}: failed={sorted(f)} expected={sorted(want)} {"OK" if ok else "MISMATCH"}')
    print("allOk", allok)
    sys.exit(0 if allok else 1)

main(sys.argv[1])
