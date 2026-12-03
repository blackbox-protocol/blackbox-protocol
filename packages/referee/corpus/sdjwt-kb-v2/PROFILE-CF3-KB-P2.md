# CF3-KB-P2: holder binding, ES256 arm (KB-v2; registered before inputs)

Copyright Black Box Protocol.
- **Derived from:** CF3-KB-P1 (items/launch/prereg-kb1/PROFILE-CF3-KB-P1.json, sha256 f22d8016…1ead).
- **Answers:** 45's two forward notes for KB-v2, and 45's note on the thin ACCEPT guard.
- **Only the parameters below differ from CF3-KB-P1.**

| Parameter | CF3-KB-P1 | CF3-KB-P2 | Class |
|---|---|---|---|
| holder key type (cnf.jwk) | OKP Ed25519 | **EC P-256 only** | TEST-PROFILE POLICY (RFC 9901 leaves the key type to the profile) |
| accepted KB-JWT alg | EdDSA | **ES256 only** | TEST-PROFILE POLICY (RFC 9901 7.3 step 5.b excludes none; the set is the profile's) |
| issuer key and alg | Ed25519, EdDSA | unchanged (Ed25519, EdDSA) | as P1 |
| key binding required, iat window 300 s, nonce/aud from context, sd_hash SHA-256 | as P1 | unchanged | as P1 |

**Check vocabulary.** As LF2 v2.x, with three changes:
- **New: KB_KEY_TYPE.** The cnf.jwk is a usable public key, but outside the profile's key type or algorithm.
- **KB_KEY_FROM_CNF is now used for two facts, recorded as distinct reasons in EXPECTATIONS.json:**
  - CNF_NO_JWK: cnf present without a jwk member, for example kid only;
  - CNF_MALFORMED: cnf.jwk present but not a usable key.
  - This is 45's note 1: the KB-v1 code KEY_TYPE_OUTSIDE_PROFILE covered both "not the profile key type" and "no jwk". KB-v2 separates them into KB_KEY_TYPE and KB_KEY_FROM_CNF / CNF_NO_JWK.

**45's note 2 (malformed cnf), settled before any run:**
- The corpus expectation for KB2-17 (cnf.jwk without "y") is **REJECT** (RFC 9901 7.3 step 5.a: the Holder key cannot be determined).
- For a later comparator run, the classification is registered here:
  - a library that refuses on its own is a library REJECT;
  - an adapter that cannot build the key before calling the library is ERROR, with the reason CNF_MALFORMED_ADAPTER, never a library REJECT;
  - a library that reaches the adapter's key callback with the malformed cnf, and is refused by that callback, is NOT_SUPPORTED (4b, the callback's refusal), as A7 did for KEY_UNUSABLE_BY_ADAPTER.
- No comparator run is registered by this file.
