# LF2 process adapter for OWF sd-jwt 0.10.4 (PyPI). Pre-registration: items/launch/LF2-PROCESS-ADAPTERS-PREREG.md.
# Calls the library's own verifier ONCE with a fixed configuration; adds no check of its own; prints one JSON line.
# Usage: python python-sd-jwt-adapter.py <corpusDir> <corpusId> <caseId> <inputRel>
import hashlib, json, sys, os, traceback
from jwcrypto.jwk import JWK
from sd_jwt.verifier import SDJWTVerifier
corpus_dir, corpus_id, case_id, input_rel = sys.argv[1:5]
base = {"schema": "bb-eu-adapter-result-2", "adapterId": "python-sd-jwt", "library": {"name": "sd-jwt", "version": "0.10.4"}, "corpusId": corpus_id, "caseId": case_id}
raw = open(os.path.join(corpus_dir, input_rel), "rb").read()
input_sha = hashlib.sha256(raw).hexdigest()
token = raw.decode("utf-8").strip()
ctx = json.load(open(os.path.join(corpus_dir, "context.json")))
keys = json.load(open(os.path.join(corpus_dir, "keys.public.json")))
issuer_key = JWK.from_json(json.dumps(keys["issuer"]))
configuration = {
    "enforced": ["issuer signature with keys.public.json issuer (cb_get_issuer_key)", "Disclosure parsing and digest matching"],
    "notEnforced": ["key binding (amendment A4: the library's KB-JWT verification supports ES256 only through its public constructor and every corpus KB-JWT is EdDSA, so expected_aud/expected_nonce are NOT passed and the library does not verify the KB-JWT)", "current time / KB-JWT iat window (no library option)", "accepted JWS algorithms (no option)", "issuer typ (no option)", "trusted iss value (not checked)"],
}
kwargs = {"serialization_format": "compact"}  # A4: no expected_aud / expected_nonce, so no key-binding verification
configuration["passed"] = {"cb_get_issuer_key": "keys.public.json issuer (JWK)", **kwargs}
try:
    SDJWTVerifier(token, lambda iss, header: issuer_key, **kwargs)
    out = {**base, "inputSha256": input_sha, "verdict": "ACCEPT", "rejection": None, "configuration": configuration}
except Exception as e:  # raised by the library (input handling above is outside this try)
    frames = traceback.extract_tb(e.__traceback__)
    raising = frames[-1].filename if frames else ""
    mod = "sd_jwt" if "/sd_jwt/" in raising else ("jwcrypto" if "/jwcrypto/" in raising else os.path.basename(raising))
    through = any(("/sd_jwt/" in f.filename) or ("/jwcrypto/" in f.filename) for f in frames)
    from jwcrypto.common import JWException
    out = {**base, "inputSha256": input_sha, "verdict": "REJECT", "rejection": {"errorClass": type(e).__module__ + "." + type(e).__name__, "raisingModule": mod,
        "isValueError": isinstance(e, ValueError), "isJWException": isinstance(e, JWException), "throughLibrary": through, "message": str(e)[:500]}, "configuration": configuration}
sys.stdout.write(json.dumps(out) + "\n")
