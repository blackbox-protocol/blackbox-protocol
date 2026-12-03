# BBP-MDOC-ISSUERAUTH-CORPUS-v1

Copyright Black Box Protocol. 13 cases of mdoc reader issuer data authentication (ISO/IEC 18013-5:2021 9.3.1 steps 1-5 and 9.3.3), profile CF15-MDOC-P1.
- Each input is the base64url CBOR IssuerSigned (OpenID4VCI 1.0 Appendix A).
- TEST IACA and TEST document signers only: not a real issuing authority. No ISO conformity claim.
- Registration: items/launch/prereg-mdoc1 (f82249c, 3816ebb).
- Read only through loadFrozenCorpus().
