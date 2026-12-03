# CF3-KB-P4: ES256 header-key SD-JWT VC profile for BBP-SDJWT-KB-CORPUS-v4 (REGISTERED before any input; scope item 7, VC-K; amends CF3-KB-P3)

Copyright Black Box Protocol.

**Why this amendment exists.** LF10 run-1 (items/launch/results/lf10/run-1) stopped at CTRL-OK.
- VC-K 9.0.0 parses the issuer-signed JWT as an SD-JWT VC (VerifiableCredentialSdJwt). It refused the KB-v3 control with "Field 'vct' is required".
- BBP-SDJWT-KB-CORPUS-v3 is plain SD-JWT (RFC 9901). It stays frozen and unchanged.

**The change.** CF3-KB-P4 is CF3-KB-P3 with two changes to every issuer-signed JWT:
- header `typ` is `dc+sd-jwt` (draft-ietf-oauth-sd-jwt-vc-27 2.2.1, sha256 796be1b4…ab8a);
- payload claim `vct` is `urn:bbp:test:kb:1` (2.2.2).

**Unchanged:** cases (KB4-C01 to C05, KB4-01 to KB4-19 mirror KB3-), checks, reasons, the dependency rule, keys handling, and the self-asserted header key with no trust decision.

**Corpus-authoring rules:** as CF3-KB-P3 (fixture-validity check on the controls, independent cross-check, R4-3 N/A).
