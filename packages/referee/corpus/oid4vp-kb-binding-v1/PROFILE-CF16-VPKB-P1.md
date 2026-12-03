# CF16-VPKB-P1: OpenID4VP Key Binding JWT nonce and aud binding (crypto arm of plan item 6; registered before inputs)

Copyright Black Box Protocol. Sources: SOURCES.json.

## Input
- One SD-JWT VC presentation with a Key Binding JWT (compact SD-JWT+KB), per case.
- A context: the channel (redirect or dc_api), the request client_id (full, including any Client Identifier Prefix), the origin (dc_api only), the request nonce, and the reference time.

## The verifier checks
- The KB-JWT is checked per RFC 9901: signature under the cnf key, typ kb+jwt, sd_hash. Every case is valid in these respects. Only the two bindings below vary.
- **NONCE.** KB-JWT nonce equals the request nonce (OID4VP line 3178).
- **AUD_FULL_CLIENT_ID** (redirect channel). KB-JWT aud is a string exactly equal to the full Client Identifier, including any prefix (lines 3179 and 1909).
- **AUD_ORIGIN_DC_API** (dc_api channel). aud equals "origin:" followed by the request origin (line 2543).

## Fixtures
- ES256 issuer and ES256 holder TEST keys.
- One selectively disclosable claim.
- iat 2026-06-01T00:00:00Z.

## Profile policy
- **None:** every REJECT cites a MUST.
- **No case for the aud-as-array or origin-normalization questions:** no citable rule.

## Corpus-authoring rules
- Fixture-validity check on the three controls (node:crypto).
- Independent Python cross-check (cryptography): each REJECT fails exactly its check.
- No alg-none case.

## Not covered
- Client Identifier Prefix authentication;
- request signing;
- response encryption;
- response_uri handling;
- DCQL matching (LF3).
