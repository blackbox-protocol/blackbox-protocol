# API stability

> **Scope of this release (Black Box Protocol v1.0).** Shipped: `@blackbox/core`, the `blackbox` CLI, `@blackbox/verify`, `@blackbox/repro` and the MCP server (`@blackbox/mcp-server`) with four read-only tools: `inspect_receipt`, `verify_receipt`, `check_replay` and `check_chain`. **Not in this release:** the Gate (`@blackbox/gate`), the connectors (AI-agent, GitHub Actions and HTTP), the transparency-log package and the `evaluate_gate` tool. Sections below name those components only to say that they are not distributed in v1.0.

This release is **Black Box Protocol v1.0**. Every workspace `package.json` carries `"private": true`. The public packages (@blackbox/core, @blackbox/verify, @blackbox/repro and the CLI) carry version `1.0.0`; the other workspace packages carry `0.1.0`. No package is published to any registry by the current state of this repository.

This document describes which surfaces are intended to remain stable through the 1.x series, which surfaces are explicitly not stability promises, and how breaking changes will be handled when they occur. It is a posture statement, not a guarantee.

## What is public

The following surfaces are the substrate's documented public surface area. Callers are expected to depend on these. The stability intent below applies (see "Stability intent" below).

### `@blackbox/core` TypeScript exports

Public entry point: `./src/index.ts`.

Public subpath: `./replay-tracker-file` (file-backed replay tracker).

Public subpath: `./es256-node` (node-only ES256 signer built on `node:crypto`; not part of the browser bundle). The root export also carries `issueEs256Attestation`, `p256Verify`, `p256IsValidPublicKey`, `ES256_ALG` and `ESP256_ALG`; `p256Verify` is plain BigInt arithmetic with no `node:crypto` import, so the browser bundle stays free of Node built-ins.

Public subpath: `./ml-dsa` (ML-DSA receipt identifiers, sizes, `issueMlDsaAttestation`, and the `MlDsaVerifier` / `MlDsaVerificationContext` types). EXPERIMENTAL: post-quantum receipts are not a stability promise; the verifier implementation, `@blackbox/pqsig`, is not distributed in v1.0.

Which export is stable and which is experimental is recorded per subpath in `packages/core/api/core-api.json`. `pnpm run api:check` fails when the exported surface differs from that file, when a package subpath is exported but not classified there, or when a stable export depends on a non-stable type.

The exported symbol set covers issuance, verification, COSE_Sign1 / COSE_Sign envelopes, deterministic CBOR, replay tracking, chain verification, multi-signer verification, receipt hashing, and error/type definitions. The exact symbol set is the source of truth — read `packages/core/src/index.ts` and `packages/core/src/replay-tracker-file.ts` for the current export list.

Breaking change before launch (recorded in `CHANGELOG.md`): public issuance requires a stream ID. `issueAttestation`, `issueAttestationWithSecretKeyCleanup`, `issueEs256Attestation`, `issueMultiSignerAttestation`, `issueMultiSignerAttestationWithSecretKeyCleanup`, `issueMixedMultiSignerAttestation` and `issueMlDsaAttestation` (`@blackbox/core/ml-dsa`) take `streamId: string` as a required field of their input types, and refuse an absent or empty one at runtime with `IssuanceError`, signing nothing. The stream ID names the sequence a receipt belongs to, not a request. The cosign functions (`cosignAttestation`, `cosignAttestationWithSecretKeyCleanup`, `cosignMixedAttestation`) keep the body's stream ID and cannot add one, so they refuse a body that carries none. Issuing a receipt with no stream ID is not part of the public API.

The browser-targeted ESM bundle of `@blackbox/core` is a public delivery target. The bundle uses no Node built-ins and stays under 250 KB.

### `blackbox` CLI

Public commands: `sign`, `verify`, `inspect`, `cosign`.

The CLI's `--help` output is the canonical reference for documented flags. Documented flags are part of the public CLI interface; undocumented flags or output-format internals are not.

Breaking change before launch (recorded in `CHANGELOG.md`): `blackbox sign` requires `--stream-id`; there is no default, and the CLI never makes one up. The stream ID names the SEQUENCE a receipt belongs to (one ID for the whole sequence, not a new one per request; the counter orders receipts within it). `sign` without it exits non-zero and writes no receipt. `blackbox cosign` keeps the input's stream ID and cannot add one, so it refuses an input envelope that carries none and writes nothing; sign that input again with `--stream-id`.

### Receipt format and verification behavior

The on-the-wire receipt format is documented in `SCHEMA.cddl` (CDDL per RFC 8610). The seven-axis verifier verdict shape and the per-axis error code identifiers (`SIGNATURE_INVALID`, `PROTECTED_HEADERS_INVALID`, `KEY_ID_MISMATCH`, `ISSUER_NOT_AUTHORIZED`, `TEMPORAL_AXIS_FAILED`, `KEY_REVOKED`, `PUBLIC_KEY_NOT_RESOLVED`, `ENVELOPE_PARSE_FAILED`, `PROTECTED_HEADERS_PARSE_FAILED`, and the others surfaced by `packages/core/src/verifier.ts`) are public verification surface.

Revocation-evidence contract (Chair ruling A2, 29 Nov 2026): for malformed revocation evidence, `verifyAttestation` and `verifyMultiSignerReceipt` RETURN a fail-closed verdict (`REVOCATION_EVIDENCE_INVALID`, never `KEY_REVOKED`) and never throw; malformed evidence is never treated as an empty or valid set, and no caller-supplied function runs. This supersedes the earlier exception behaviour for these inputs (CHANGELOG, Unreleased). The superseded test expectations are kept as history in `items/launch/w1reg/superseded/`.

Trust-anchor bundle JSON shape is documented in `packages/cli/src/util/bundle.ts`.

Signature algorithms: a single-signer (COSE_Sign1) receipt carries alg EdDSA (-8), ES256 (-7) or ESP256 (-9), and the verifier requires a bundle key of the matching form: 32 bytes for Ed25519, or a 65-byte uncompressed P-256 point for -7 / -9. A key of the other form never verifies. Multi-signer (COSE_Sign) receipts accept the same three algorithms per signer (`issueMixedMultiSignerAttestation`, `cosignMixedAttestation`; the body alg must equal the body issuer's own signer alg). ECDSA signatures are not unique (the high-S twin of a valid signature is also accepted, and a signer that draws a fresh nonce signs the same content differently each time), so receipts are identified by `receiptContentHash` and by replay scope (nonce and counter), never by envelope bytes. Signing for ES256 is supplied by the caller (`issueEs256Attestation` takes a `sign` callback); the pure-JS verifier is not constant-time and is meant for public data only.

### Experimental public API (not a stability promise)

Public subpath: `@blackbox/core/experimental` (`packages/core/src/experimental.ts`). It carries the trust list (trust-anchor registry: `buildTrustAnchorRegistry`, `lookupBundle`, `resolveAuthority`, `validateTopology`, `listBundleVersions`, `isAuthorityValid`, `TrustAnchorRegistryError`), the network map (authority topology: `resolveAuthorityLineage`, `assertResolvedTopology`, `sortAuthorityNodes`, `sortLineageEdges`, `topologyKeyId`, `TOPOLOGY_FAILURE_CODES`, `TOPOLOGY_MODULE_VERSION`) and the verification sessions (`buildVerificationSession`, `finalizeVerificationSession`, `VERIFICATION_SESSION_STATES`). These names are public, documented (`docs/internal/REGISTRY-TOPOLOGY-SESSIONS.md`) and tested (`registry-topology-session.test.ts`, `experimental-api.test.ts`), but their shapes, error codes and defaults may change in any release without a major-version change. They are not exported by the stable entry point. The rest of `src/internal.ts` stays internal.

### `@blackbox/mcp-server` (preview package)

The MCP server is in the repository as a preview package: documented (`packages/mcp-server/README.md`), tested (40 tests as counted by `pnpm --filter @blackbox/mcp-server test` on 2026-11-25, including a real SDK client over stdio) and built on the official MCP TypeScript SDK at an exact pinned version. Its tool names, resource names and reply shapes are not a stability promise in this release.
### `@blackbox/tlog` (not distributed in v1.0)

The transparency log package is not distributed in v1.0. This release contains no transparency log, no witness and no instructions or tests for one, and offers no trusted time.

### Connectors (not distributed in v1.0)

The connector packages are not distributed in v1.0. This release contains no connector and no connector codec entry point.

### Evidence reproducibility harness (not distributed in v1.0)

The `@blackbox/evidence` test, property, fuzz and vector harness is not distributed in v1.0. This release contains none of its commands or files.

## What is not public / not a stability promise

The following surfaces are explicitly excluded from this stability posture.

- **Internal implementation files.** Everything under each package's `src/` directory that is not re-exported through that package's documented entry point is internal. Internals may be renamed, restructured, merged, or split at any time without notice.
- **Symbols prefixed with `_`.** Convention: a leading underscore (e.g., `_INTERNALS` on the file-backed replay tracker) marks an internal-by-convention export retained for test or operator-tooling reach-through. Callers must not depend on underscore-prefixed exports.
- **Test harnesses, test fixtures, and test files.** Anything under `packages/*/tests/` is a test surface. Test counts, test names, fixture paths, fixture contents, and seeded-PRNG iteration counts may change.
- **Workflow files and CI configuration.** No workflow file is distributed in v1.0; CI configuration is not a downstream contract.
- **Non-public maintainer documentation, scripts, and tooling.** Anything outside this repository, or referenced only by non-public maintainer logs, is out of scope for this stability posture.
- **Examples, demos, and counterexample artifacts.** Any example or captured evidence artifact is illustrative, not contract.

## Stability intent (1.x)

The 1.0 version number identifies this release; it is not a guarantee of API stability. Public surfaces are intended to remain reasonably stable through the 1.x series where feasible. No claim of complete API freeze, full backward compatibility through all future versions, or guaranteed absence of breaking changes is made.

A future major version (2.0 or beyond) is not promised by this document and is not on a fixed schedule.

The following classes of fixes may require a breaking change in any 1.x release:

- security-correctness fixes;
- cryptographic-correctness fixes (e.g., a fix to signing, verification, hashing, or CBOR encoding behavior);
- verifier-correctness fixes (e.g., a fix to the seven-axis verdict order or to a per-axis error code's semantics);
- standards-correctness fixes (e.g., a fix to align RFC 8032 / RFC 8949 / RFC 9052 / RFC 8610 behavior with the spec);
- schema-correctness fixes (e.g., a CDDL change required to model the on-the-wire receipt format correctly).

Where a breaking change can be deferred or avoided without compromising correctness, it will be.

## Build reproducibility posture

The substrate's tracked build outputs are reproducible across repeated clean local builds on the same operating system. The current build surface consists of:

- `packages/cli/dist/cli.js` — single self-contained ESM bundle produced by `esbuild` (`packages/cli/esbuild.config.mjs`). This artifact is **tracked in git** as a published-bundle baseline.
- `packages/core/dist/browser/blackbox-core.js` — single self-contained ESM bundle targeting browsers and standards-conformant edge runtimes, produced by `esbuild` (`packages/core/browser-build.config.mjs`). Untracked; regenerated by `pnpm --filter @blackbox/core run build:browser`.
- `packages/core/dist/browser/blackbox-core.meta.json` — esbuild metafile describing the bundle's inputs. Untracked; regenerated alongside the browser bundle.

No package's `build` script produces `tsc` emit: each is either an `esbuild` invocation (CLI, core browser) or `tsc --noEmit` (the TypeScript packages). The one `tsc` emit is core's `build:dist` (`packages/core/tsconfig.build.json`), which writes untracked JavaScript and declaration files to `packages/core/dist/` for the API manifest check (`pnpm run api:check`); it is neither tracked nor published. No `.tsbuildinfo` files are written. No sourcemaps are emitted. No timestamps are embedded in any tracked output. Generated artifacts use LF-only line terminators on every platform.

Repeated clean local builds of all three artifacts produce byte-identical outputs (compared by SHA-256 across passes). The tracked `packages/cli/dist/cli.js` matches the bytes produced by a fresh local clean build with the pinned esbuild version. The esbuild metafile path references are relative and forward-slash, with no absolute-path leakage.

Cross-operating-system byte identity of these artifacts (Linux vs. Windows vs. macOS) is not currently proven within this repository: the workspace CI matrix exercises Linux, Windows, and macOS for the evidence test suite, but does not yet capture and compare build-artifact hashes across the three runners. The current posture is therefore "reproducible on the same operating system with the same pinned toolchain"; cross-OS bit-for-bit identity is a latent property of the build configuration (no nondeterminism source has been identified) but is not asserted as a guarantee today. No registry-publication path relies on cross-OS byte identity, since every package manifest currently carries `"private": true`.

## Breaking-change handling

When a breaking change ships, it is handled as follows:

- The change is documented under a clearly labeled `### Changed` (or, where applicable, `### Removed`) entry in `CHANGELOG.md`, with a one-line summary of what changed and the public-facing reason.
- If migration guidance is feasible, it is recorded inline in the CHANGELOG entry or in a linked document.
- The change is reflected in the corresponding public source / docs (entry-point `src/index.ts`, the relevant package's README, `SCHEMA.cddl`, etc.).
- No silent rename, silent removal, or silent semantic change is intended.

If a breaking change is observed in a public surface and is not documented in `CHANGELOG.md`, that is a bug — please file an issue.

## Package-specific notes

### `@blackbox/core`

The verifier library. The seven-axis verdict shape and the per-axis error code identifiers are security-relevant and are not silently broken. The exact set of axes and the per-axis ordering are documented in `THREAT-MODEL.md` and exercised by the core test suite (the separate evidence harness is not distributed in v1.0). The `verifyAttestation()` / `verifyMultiSignerReceipt()` return shapes are public surface.

### `blackbox` (CLI)

The four documented subcommands (`sign`, `verify`, `inspect`, `cosign`) and their documented flag sets are public CLI interface. `sign --stream-id` is required and `cosign` refuses an input with no stream ID (see "`blackbox` CLI" above). Output formatting changes that materially affect machine-readable output (`--json`) are treated as a breaking change. Cosmetic changes to human-readable table output are not.

### `@blackbox/gate` (not distributed in v1.0)

The Gate is not distributed in v1.0. This release contains no Gate source, no Gate package and no instructions to build, install or test one, and no part of it is public API. Verifying a receipt confers no authority to execute any action.

### Connectors, evidence harness and external interop harnesses (not distributed in v1.0)

None of these is distributed in v1.0: no connector, no `@blackbox/evidence` harness and no external COSE interop harness is in this release.

## Non-claims

This document does not assert any of the following:

- no certification (security, formal, regulatory, conformity-assessment, or otherwise);
- no completed external audit (blackbox is **not externally audited yet**);
- no compliance guarantee, conformity-assessment claim, or evaluation against any compliance regime;
- no production-readiness guarantee;
- no tamper-proof guarantee;
- no legal-sufficiency guarantee;
- no security-sufficiency guarantee;
- no formal verification of any kind;
- no full RFC 9052 conformance claim (the substrate covers the minimal COSE_Sign1 / COSE_Sign surface its own callers use; see `THREAT-MODEL.md`);
- no claim that the API is "stable" in an absolute sense — only that it is intended to remain reasonably stable through the 1.x series where feasible.

`THREAT-MODEL.md` documents the substrate's threat model and the corresponding security non-claims in detail. `README.md` documents what blackbox is and is not. This document focuses on API surface and versioning posture; it does not supersede either of those documents.

## Pre-release posture

This repository is pre-release. Every package manifest currently carries `"private": true` and is **not published to any registry yet**. The npm publication path, when (if) it is later opened, follows the posture documented in `README.md` under "Post-launch posture": at minimum a 72-hour public scrutiny window, npm publication only for `@blackbox/core` and the `blackbox` CLI at a version later than 1.0.0. The Gate and the connectors are not distributed in v1.0. Nothing in this document authorizes any registry publication.
