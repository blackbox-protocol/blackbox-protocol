# CF3-KB-P3: ES256 header-key profile for BBP-SDJWT-KB-CORPUS-v3 (REGISTERED before any input; scope item 7, VC-K)

Copyright Black Box Protocol. CF3-KB-P3 is CF3-KB-P2 (items/launch/prereg-kb2) with **one change**, plus two header-key cases.
- **Results are not final until the Chair ratifies them.**

**The change:**
- The issuer-signed JWT is ES256 (P-256). It carries its own public key in the JWS `jwk` header parameter (RFC 7515 4.1.3).
- The verifier takes the issuer key from that header. **No trust decision is made:** the key is self-asserted. This is printed with every figure.
- It is the configuration of A-SIT Plus VC-K VerifierAgent with `trustedIssuers = null` (VerifierAgent.kt 32-39: "issuer signatures are only verified against the key the credential asserts itself, i.e. no trust decision is made").

**Unchanged from CF3-KB-P2:**
- the holder key is EC P-256 and the KB-JWT is ES256;
- Key Binding is required;
- the 300 s iat window, nonce and aud come from the context;
- sd_hash is SHA-256;
- RFC 9901 (fd4cb791…84eb) is the source.

**Cases:**
- KB3-C01 to C05 and KB3-01 to KB3-17 mirror KB2-C01 to C05 and KB2-01 to KB2-17 one for one, with the same checks, reasons and dependency rule.
- **KB3-18 (ISSUER_SIGNATURE):** the header `jwk` is a different P-256 key from the one that signed the issuer JWT (RFC 7515 5.2 step 8; RFC 9901 7.1 step 3).
- **KB3-19 (ISSUER_KEY_FROM_HEADER):** the issuer JWT has neither `jwk` nor `x5c`. The profile has no other key source, so the signature cannot be validated (RFC 9901 7.1 step 3, "using the key ... determined by the profile").

**Corpus-authoring rules:**
1. Fixture-validity check on the five controls (node:crypto).
2. Independent cross-check (Python cryptography).
3. R4-3 schema control: N/A.
4. TEST keys in memory only. Public JWKs only are kept.

**Host clock:** no time-based check is credited to VC-K unless shown. VC-K's verifyVpSdJwt (ValidatorSdJwt.kt 54-109) reads no KB-JWT iat. KB_IAT_WINDOW is expected UNAVAILABLE and is confirmed by the arm's registration.
