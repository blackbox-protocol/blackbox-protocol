# SPDX-License-Identifier: Apache-2.0
# Copyright Black Box Protocol. BBP-MDOC-ISSUERAUTH-CORPUS-v1 independent cross-check (same author, different implementation:
# Python cbor2 5.6.5 + cryptography 48.0.0, venv <local build folder>\eu-launch\mdoc1-venv, wheels pinned in mdoc1-wheels\SHA256SUMS.txt).
# Evaluates ISO/IEC 18013-5:2021 9.3.1 steps 1-5 and 9.3.3 per case and checks satisfiability: every control passes every check;
# every REJECT fails exactly its registered check. Dependency rule (registered, RPA-04 precedent): if X5CHAIN_PRESENT fails, the
# certificate-dependent checks are not evaluated; if CERT_PATH fails, IACA_COUNTRY / IACA_STATE are not evaluated (9.3.3 applies
# them to certificates issued by the IACA).
# usage: python mdoc1-crosscheck.py <corpus-dir> <EXPECTATIONS.json>
import base64, datetime, hashlib, json, sys
import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import NameOID

corpus, exp_path = sys.argv[1], sys.argv[2]
ctx = json.load(open(f"{corpus}/context.json", encoding="utf-8"))
rows = json.load(open(f"{corpus}/CORPUS.json", encoding="utf-8"))["cases"]
exp = {c["caseId"]: c for c in json.load(open(exp_path, encoding="utf-8"))["cases"]}
NOW = datetime.datetime(2026, 6, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
iaca = x509.load_pem_x509_certificate(ctx["iacaPem"].encode())

def attr(cert, oid):
    v = cert.subject.get_attributes_for_oid(oid)
    return v[0].value if v else None

def tdate(v):
    if isinstance(v, datetime.datetime): return v
    return datetime.datetime.fromisoformat(str(v).replace("Z", "+00:00"))

def evaluate(raw):
    r = {}
    issuer_signed = cbor2.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    protected, unprotected, payload, sig = issuer_signed["issuerAuth"]
    mso = cbor2.loads(cbor2.loads(payload).value)                      # MobileSecurityObjectBytes = #6.24(bstr .cbor MSO)
    der = unprotected.get(33) if isinstance(unprotected, dict) else None
    r["X5CHAIN_PRESENT"] = der is not None
    cert = x509.load_der_x509_certificate(der if isinstance(der, bytes) else der[0]) if der is not None else None
    if cert is not None:
        try:
            iaca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
            linked = cert.issuer == iaca.subject
        except Exception:
            linked = False
        r["CERT_PATH"] = linked and cert.not_valid_before_utc <= NOW <= cert.not_valid_after_utc and iaca.not_valid_before_utc <= NOW <= iaca.not_valid_after_utc
        if r["CERT_PATH"]:
            r["IACA_COUNTRY"] = attr(cert, NameOID.COUNTRY_NAME) == attr(iaca, NameOID.COUNTRY_NAME)
            a, b = attr(cert, NameOID.STATE_OR_PROVINCE_NAME), attr(iaca, NameOID.STATE_OR_PROVINCE_NAME)
            r["IACA_STATE"] = (a is None or b is None) or a == b
        sig_structure = cbor2.dumps(["Signature1", protected, b"", payload])
        try:
            cert.public_key().verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), sig_structure, ec.ECDSA(hashes.SHA256()))
            r["ISSUERAUTH_SIGNATURE"] = True
        except Exception:
            r["ISSUERAUTH_SIGNATURE"] = False
        signed = tdate(mso["validityInfo"]["signed"])
        r["SIGNED_IN_CERT_VALIDITY"] = cert.not_valid_before_utc <= signed <= cert.not_valid_after_utc
    alg = {"SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384, "SHA-512": hashlib.sha512}[mso["digestAlgorithm"]]
    ok = True
    for ns, items in issuer_signed["nameSpaces"].items():
        for tagged in items:
            item = cbor2.loads(tagged.value)
            ok = ok and alg(cbor2.dumps(tagged)).digest() == mso["valueDigests"][ns][item["digestID"]]
    r["VALUE_DIGEST"] = ok
    r["DOCTYPE"] = mso["docType"] == ctx["expectedDocType"]
    r["VALID_FROM"] = NOW >= tdate(mso["validityInfo"]["validFrom"])
    r["VALID_UNTIL"] = tdate(mso["validityInfo"]["validUntil"]) >= NOW
    return r

ALL = ["X5CHAIN_PRESENT", "CERT_PATH", "IACA_COUNTRY", "IACA_STATE", "ISSUERAUTH_SIGNATURE", "VALUE_DIGEST", "DOCTYPE", "VALID_FROM", "VALID_UNTIL", "SIGNED_IN_CERT_VALIDITY"]
bad = 0
for row in rows:
    raw = open(f"{corpus}/{row['input']}", encoding="ascii").read().strip()
    got = evaluate(raw)
    failing = [k for k in ALL if got.get(k) is False]
    e = exp[row["caseId"]]
    want = [] if e["expected"] == "ACCEPT" else [e["check"]]
    verdict = "OK" if failing == want else "MISMATCH"
    if verdict != "OK": bad += 1
    print(f"{row['caseId']}: expected {e['expected']} {want} | failing {failing} | not evaluated {[k for k in ALL if k not in got]} | {verdict}")
print(f"crosscheck: {len(rows) - bad}/{len(rows)} as registered")
sys.exit(1 if bad else 0)
# Erratum (published copy, Owner decisions 1 Dec 2026). This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `190e9c9c90386db2564156342af50df2842ff06f717fc78e8d7b892ed3d31947`. No receipt or evidence file is altered.
