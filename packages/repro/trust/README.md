# Trust-bundle file for the receipts in this kit

Copyright Black Box Protocol.

`published-receipts.cli-bundle.TEST.json` lets anyone run the public CLI's seven-axis check on the receipts under `packages/repro/results/`.

```
node packages/cli/dist/cli.js verify packages/repro/results/sd-jwt-js-v2.3/receipt.cbor \
  --bundle packages/repro/trust/published-receipts.cli-bundle.TEST.json \
  --signer-key-id bb-referee-lf2-TEST:0
```

Use `--signer-key-id bb-referee-lf8-TEST:0` for `auth0-mdl-run-2`. Expected: five axes pass (cryptographic, semantic, authorization, temporal, revocation); replay and chain print `not_evaluated`, because these receipts carry no chain link and no replay state is supplied.

## What this file is, and is not
- **It is a TEST bundle.** The one public key in it is derived from the public label `blackbox-referee-LF2-TEST-results-key-not-a-secret-v1`. Anyone can derive the matching private key, so a passing signature check shows the receipt bytes are intact and were made with that label's key. **It does not establish who published the receipt.**
- **It is not the Owner's results key** and not a root of trust.
- `not_evaluated` on the replay axis means no replay state was checked. A valid receipt is never an authorization to do anything.
- The file is rebuilt deterministically from the receipts' own headers; the issuer names and bundle version in it are the ones those receipts carry.

For the full re-check of a result (bindings re-derived from the evidence, pinned components re-hashed, corpus re-hashed), use the reproduction guide, `packages/repro/REPRODUCTION.md`.
