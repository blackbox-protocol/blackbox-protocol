# Re-checking the published receipts (one command)

After the workspace install (README "Reproduce the results locally"), from the repository root:

```
cd packages/verify
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts                     # every published receipt and the EU receipt chain
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts ../repro/results    # only the five receipts of the reproduction kit
node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts --chain             # only the receipt-chain check
```

For every folder that holds `receipt.cbor` and `evidence.json`, the check (`packages/verify/src/recheck.ts`) does five things. It only reads.

1. **Signer.** The signer is resolved from the published TEST trust material in `packages/referee/trust` and `packages/repro/trust` (public keys and bundles only). These are TEST keys: they show the integrity of the record, not who published it. The publisher signature is the separate signed publication manifest.
2. **Signature and bindings.** The receipt signature is checked. Every signed binding (plan, recorder output, judge verdict, checker result) is derived again from `evidence.json`.
3. **Components.** Every pinned adapter component on this host is re-hashed against its pin. The kit's components are in `packages/repro/configs`, used only for the receipts that `configs/PROVENANCE.json` declares. A component with another hash FAILS; an absent one makes the result INCOMPLETE.
4. **Corpus.** Each corpus the plan names is found by its own identifier and re-hashed against its recorded roots. The plan's expectations must equal the corpus expectations.
5. **Chain.** The EU run receipts are checked link by link. The one withheld receipt is reported as `WITHHELD_LINK` and never reconstructed: one receipt in the published execution sequence is withheld pending maintainer disclosure. Available chain links can be checked, but complete chain continuity cannot currently be established publicly. The withheld link establishes neither successful validation nor evidence tampering.

**One EU run on its own:** the EU run receipts form one chain, so naming a single EU run folder reports a chain FAIL (the earlier links are not in what was named). Check the whole EU results folder instead and read that run's row: `node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts ../../items/launch/results` (exit 3: no FAIL; the chain row is one `WITHHELD_LINK`). Folders outside the chain (for example `../repro/results/sd-jwt-js-v2.3`) can be checked on their own.

**One corpus exception:** the original expectations of `rp-access-cert-v1` are withheld (local environment identifier), so the expectation comparison for that corpus prints "NOT SHOWN". A sanitized, unbound copy for reading is `docs/derivatives/rp-access-cert-v1.EXPECTATIONS.DERIVATIVE.json`.

**Output:** one row per receipt (`run | status | not evaluated | reason`), then one row per receipt chain. The column next to the status names the verification axes that were NOT evaluated for that receipt: this offline check passes no replay tracker and no chain context, so it reads `replay,chain` (`-` when the receipt failed before the axes were known). A PASS therefore does not show that a receipt was not used before. The summary line ends with how many receipts had each axis not evaluated. INCOMPLETE always carries a registered reason (README "Check a receipt") and is never PASS. Exit codes:
- 0: all PASS;
- 3: no FAIL, some INCOMPLETE;
- 1: any FAIL, or an INCOMPLETE without a registered reason.

**Limits:** the check does not re-run any adapter or library, and it does not judge whether an expectation is right. Re-execution is the reproduction kit (`packages/repro/REPRODUCTION.md`).
