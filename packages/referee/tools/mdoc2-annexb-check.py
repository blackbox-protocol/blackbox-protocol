# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-MDOC-ISSUERAUTH-CORPUS-v2 independent Annex B extension check (Python cryptography): every IACA /
# document-signer certificate in context.json carries the CF15-MDOC-P2 extension set; the DS certificates have no basicConstraints.
# usage: python -I mdoc2-annexb-check.py <corpus-dir>
import hashlib, json, os, sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID

ctx = json.load(open(os.path.join(sys.argv[1], "context.json"), encoding="utf-8"))
certs = {"iaca": ctx["iacaPem"], **ctx["certificatesPem"]}
bad = 0
for name, pem in certs.items():
    c = x509.load_pem_x509_certificate(pem.encode())
    ext = {e.oid: e for e in c.extensions}
    errs = []
    spki = c.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ski = ext.get(ExtensionOID.SUBJECT_KEY_IDENTIFIER)
    if ski is None or ski.value.digest != x509.SubjectKeyIdentifier.from_public_key(c.public_key()).digest: errs.append("SKI")
    if ExtensionOID.ISSUER_ALTERNATIVE_NAME not in ext: errs.append("IAN")
    crl = ext.get(ExtensionOID.CRL_DISTRIBUTION_POINTS)
    if crl is None or not all(p.full_name and any(isinstance(g, x509.UniformResourceIdentifier) for g in p.full_name) and p.reasons is None and p.crl_issuer is None for p in crl.value): errs.append("CRLDP")
    ku = ext.get(ExtensionOID.KEY_USAGE)
    if name in ("iaca", "otherca"):
        bc = ext.get(ExtensionOID.BASIC_CONSTRAINTS)
        if bc is None or not bc.critical or not bc.value.ca or bc.value.path_length != 0: errs.append("BC")
        if ku is None or not ku.critical or not ku.value.key_cert_sign or not ku.value.crl_sign: errs.append("KU")
    else:
        if ExtensionOID.BASIC_CONSTRAINTS in ext: errs.append("BC-present")
        if ku is None or not ku.critical or not ku.value.digital_signature: errs.append("KU")
        eku = ext.get(ExtensionOID.EXTENDED_KEY_USAGE)
        if eku is None or not eku.critical or [o.dotted_string for o in eku.value] != ["1.0.18013.5.1.2"]: errs.append("EKU")
        if ExtensionOID.AUTHORITY_KEY_IDENTIFIER not in ext: errs.append("AKI")
    bad += 1 if errs else 0
    print(f"{name}: {'OK' if not errs else 'FAIL ' + ','.join(errs)}")
print(f"annexb: {len(certs) - bad}/{len(certs)} certificates conform to CF15-MDOC-P2")
sys.exit(1 if bad else 0)
