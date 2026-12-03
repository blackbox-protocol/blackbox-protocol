# Published TEST verification material (public keys and bundles only)

Copyright Black Box Protocol. Registered in `items/launch/FREEZE-5-REGISTRATION.md`, section C2.

**Everything here is public TEST material.**
- These files contain no private key and no secret.
- They give receipt-format and integrity checks only. They do **not** establish an authenticated publisher identity.

| File | What it is |
|---|---|
| `referee-trust-root.TEST.json` | The TEST trust root: its public key, its expected key ID, the minimum bundle version, and the SHA-256 of the signed bundle |
| `referee-trust-bundle.TEST.cbor` | The root-signed TEST signer bundle. It authorizes the referee signer of the chained EU runs (issuer `07b07cc4…`) |
| `new-runs.cli-bundle.TEST.json` | The same EU signer as a plain JSON bundle, for the CLI |
| `legacy-runs.cli-bundle.TEST.json` | The named TEST issuers of the earlier runs (`bb-referee-lf2-TEST` … `bb-referee-lf12-TEST`, key version 0) |
| `eu-runs.withheld-links.json` | The published list of withheld chain positions (stream `bb-referee-eu-runs-v1`, counter 2), with the required statement |

**One public key:** every TEST signer above uses the public key `8c3dcfed376dc910409454a94a46278c5296c61d211c9f1de01be5f07b080e70`.
- It is the Ed25519 public key of the seed SHA-256(`blackbox-referee-LF2-TEST-results-key-not-a-secret-v1`).
- That label is public, so **anyone can sign with this key**. A TEST signature proves integrity, not who signed.

**Use:** the public verifier `packages/verify/src/recheck.ts` loads these files as data. It contains no issuer name and no key label of its own.
