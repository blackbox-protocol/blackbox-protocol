# Reference-library SUPPLEMENT — SUPPLEMENT-1 (for the v1.0.2 release)

**In v1.0.2 this supplement record (`packages/repro/SUPPLEMENT.md`, with the pinned
fingerprints below) is part of the signed release. The third-party library BYTES it
points at are fetched from public registries and are NOT covered by the release
signature — trust those through each public package's own integrity.**

## What it is

The release ships the recheck tool and all 34 receipts, but not the comparison
libraries those receipts point at. Without those libraries present, the component
re-hash step cannot run and the affected receipts are reported INCOMPLETE (reason
`COMPONENTS_NOT_ON_HOST`), never PASS.

The supplement is those comparison libraries, fetched by the release's own step
(`packages/repro`, `npm run kit:install`) from public package registries: three
reference libraries. The one that matters for this worked example is **`@sd-jwt/core`
0.19.0**. You do not need to trust any copy bundled here — fetch the package yourself
and compare it to the two hashes below, which are the exact files the receipts pin:

- `@sd-jwt/core@0.19.0` → `dist/index.mjs` — sha256 `307c93aec596932c60e58d1c9716a008b76d39eb00d664dc029c7b154d700dc2`
- `@sd-jwt/core@0.19.0` → `package.json` — sha256 `fd7b4e5229875766e77209863f833ecaaedb7bf7bca50f5fcdb21af255da3b2d`

(`SHA256.txt` in this folder lists the same two hashes.)

## How a reader reproduces it

From a fresh checkout of the release, with Node.js 22 and pnpm 9:

```
corepack pnpm install --frozen-lockfile
cd packages/repro
npm run kit:install
```

`kit:install` installs only from pinned lockfiles (`npm ci`; `pip install
--require-hashes`) and fails closed if any installed version, or a pinned file it
checks, does not match.

## Scope and limits

- **Versioned with the release.** This is `SUPPLEMENT-1`, dated 2026-12-17, shipped as
  `packages/repro/SUPPLEMENT.md` inside the v1.0.2 release tree.
- **The record is signed; the library bytes are not.** This file and its pinned
  fingerprints are covered by the v1.0.2 publication signature. The actual library bytes
  `kit:install` fetches come from public registries and are **not** covered by that
  signature — trust them through each public package's own integrity, then compare them
  to the fingerprints above, which the signature does cover.
- **`@sd-jwt/core` 0.19.0 is a version the release records as known-vulnerable**; it is
  used here only as the subject library under test, never as a trusted reference.
- Adding the libraries only lets the **component re-hash** run; it does not make any
  receipt that is INCOMPLETE for another reason (a withheld input, or a receipt whose
  library is not published at all) reach PASS.
