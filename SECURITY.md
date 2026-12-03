# Security Policy

> **Scope of this release (Black Box Protocol v1.0).** Shipped: `@blackbox/core`, the `blackbox` CLI, `@blackbox/verify`, `@blackbox/repro` and the MCP server (`@blackbox/mcp-server`) with four read-only tools: `inspect_receipt`, `verify_receipt`, `check_replay` and `check_chain`. **Not in this release:** the Gate (`@blackbox/gate`), the connectors (AI-agent, GitHub Actions and HTTP), the transparency-log package and the `evaluate_gate` tool. Sections below that describe those components document the wider codebase; they are not part of v1.0.

blackbox is a source-visible cryptographic substrate for tamper-evident attestations with deterministic encoding and deterministic verification, replay-checked when the verifier is given a replay tracker. Ed25519 signatures are deterministic; ES256 / ESP256 signatures are not (a signer draws a fresh nonce for each one). This policy describes the project's current security posture, how to report suspected vulnerabilities, what to include in a report, and what disclosure expectations the maintainers can and cannot make.

This document is companion to [THREAT-MODEL.md](THREAT-MODEL.md). Read both when assessing whether blackbox fits your risk posture.

## Supported status

- blackbox is currently in a **pre-publication, source-visible launch posture**. A reader with a copy of the source can review, integrate, and exercise it in development environments. To report a vulnerability, use the contact address below, not a public issue.
- **npm publication is deferred** until the dedicated release path lands. No package in this workspace has been published to npm yet.
- **`@blackbox/gate` is not distributed in v1.0.** Neither its source nor a package is in this release.
- The **browser bundle is dev-only for the initial launch.** `@blackbox/core` ships a browser-compatible bundle that is labeled dev-only; production browser use is out of scope until a dedicated bundle hardening step lands.
- Treat current packages as pre-release unless and until a release is explicitly published through the dedicated release path. Users embedding the source directly should pin to a specific commit hash and verify integrity through their own supply-chain controls.

## Reporting a vulnerability

- **Primary contact:** `security@blackboxprotocol.dev`
- Please do **not** disclose suspected vulnerabilities publicly before the maintainers have had a reasonable opportunity to review the report. This includes public issues, social media, blog posts, and conference talks.
- Please include enough detail to reproduce the issue. A working minimal reproduction speeds triage substantially.
- Please do **not** include production secrets, private keys, live credentials, or sensitive third-party data in a report. Use synthetic test material instead.
- Encrypted reports are welcome; if you need a key for transport encryption, request one at the contact address above.

## Methodology disputes (not security reports)

- **Contact:** `hello@blackboxprotocol.dev`. Use this address, not the security address, to challenge a registered expectation, a specification interpretation, a capability classification or a recorded observation.
- **Include:** the receipt id, or the corpus id and case id; the claim you dispute; and your evidence (the specification clause, a reproduction, or the library source line).
- **Do not** include confidential information or unpublished vulnerability details; those go to the security address above.
- **Record:** disputes and their outcomes are recorded as versioned amendments. A historical result stays distinguishable from any correction.

## What to include in a report

A good report includes:

- **Affected package or file path** — for example `packages/core/src/verifier.ts`, `packages/cli/src/commands/sign.ts`.
- **Version, commit hash, or package artifact reference** — the exact commit SHA you observed the issue against is the most useful single field.
- **Reproduction steps** — exact commands, inputs, environment (Node version, OS).
- **Expected behavior** — what the substrate should have done.
- **Observed behavior** — what it actually did. Include stack traces only after redacting any secret material.
- **Impact assessment** — your read on severity and what an attacker could do with this.
- **Subsystem touched** — note whether the issue affects:
  - receipt signing
  - receipt verification
  - transcript generation
  - replay protection
  - key revocation handling
  - multi-signer verification
  - optional gate package behavior
  - connector boundary validation
  - CLI input handling
  - package publication posture
- **Proof-of-concept** — any reproduction artifact should use **synthetic data only**. Do not attach live keys, real-world signed receipts from production systems, or third-party private material.

## Coordinated disclosure

- Maintainers will review reports in good faith and will treat them confidentially during triage.
- Maintainers may ask for clarification or additional reproduction detail.
- Maintainers may publish fixes, release notes, or advisories when appropriate, including credit to the reporter if requested.
- **No fixed response-time guarantee is made.** This is a small project at pre-publication posture; response time is best-effort.
- **No bounty program is promised.** Recognition is by acknowledgement only.

## Security scope

**In scope** (the maintainers consider reports here in scope for this policy):

- receipt signing (`@blackbox/core` issuer surface)
- receipt verification (`@blackbox/core` verifier and operational-verifier surfaces)
- transcript generation and serialization
- replay protection (per-context replay tracker + replay axis)
- revocation handling (revocation axis + trust-anchor bundle revoked-key set)
- multi-signer verification (COSE_Sign envelope path)
- optional gate package behavior (`@blackbox/gate`, including allow / deny modes and signed denial receipts; not in this release)
- CLI parsing and bounded file input (`packages/cli/`)
- connector boundary validation (the three connector codecs under `packages/connectors/`; not in this release)
- package metadata and publication posture (manifests, lockfile pin, deterministic CLI bundle)

**Out of scope** (the maintainers cannot accept responsibility for the following; reports about them are welcome as informational but will not be treated as substrate vulnerabilities):

- host compromise (the machine running the integrator is responsible for its own integrity)
- caller key leakage (callers are responsible for key custody)
- unsafe caller policy (a caller that wires the gate to a policy that authorizes everything is not a substrate issue)
- transport security outside the library (TLS, MQTT, message-queue posture is the caller's responsibility)
- deployment misconfiguration (key paths, file permissions, environment isolation)
- downstream storage of receipts, bundles, or transcripts
- malicious runtime, malicious upstream dependencies that the maintainers cannot reach
- third-party infrastructure outside the package boundary (CDN, registry, mirror)

## Cryptographic posture

- Current cryptographic backends:
  - `@noble/ed25519@2.1.0`
  - `@noble/hashes@1.5.0`
- Ed25519 signing, verification, and public-key derivation are provided by `@noble/ed25519`.
- SHA-256 and SHA-512 are provided by `@noble/hashes`.
- ES256 and ESP256 signature checks use an in-repository ECDSA P-256 verifier in plain BigInt arithmetic (`packages/core/src/p256.ts`) with no dependency beyond `@noble/hashes`. It handles public data only and makes no constant-time claim. P-256 signing is supplied by the caller; the CLI and the node-only helper `@blackbox/core/es256-node` sign through `node:crypto`.
- There is **no alternate Ed25519 backend** in the substrate. Any change to the cryptographic backend will be announced via a documented backend transition and will trigger a revisit of `THREAT-MODEL.md`.
- **Callers are responsible for key custody, key rotation, and key distribution.** The substrate signs whatever 32-byte secret key bytes the caller hands it, and the verifier checks against whatever trust-anchor bundle the caller supplies. Bundle distribution, key storage at rest, key generation entropy, and key rotation cadence are outside the substrate's responsibility.
- **JavaScript runtime timing behavior is not asserted to be constant-time.** JIT compilation, branch prediction, cache effects, garbage collection pauses, and engine internals are outside the substrate's control. Upstream `@noble/ed25519` targets algorithmic-level constant-time behavior and explicitly disclaims bit-level guarantees on JavaScript; the substrate inherits that posture without strengthening it.
- **blackbox does not claim a formal side-channel assessment.** No side-channel evaluation has been completed.

## Verification and failure posture

- The verifier returns a **structured verification result** with explicit per-axis verdicts (cryptographic, semantic, authorization, temporal, revocation, replay, chain). The composite verdict is derived from the per-axis verdicts; the verifier does not short-circuit.
- Receipt serialization is **deterministic** under the RFC 8949 deterministic-encoding subset used by the substrate. Two re-encodes of the same logical value produce byte-identical CBOR.
- **All-axis evaluation posture:** the verifier evaluates every axis on every call. The replay and chain axes are marked `not_evaluated` when their context is not supplied, rather than silently skipped. The temporal axis has no `not_evaluated` state: with no context it passes when the timestamp is well-formed RFC 3339 UTC and the counter is non-negative, and it reads no clock.
- **Replay checks** are enforced against a per-context replay tracker. In strict mode the verifier is fail-closed if the replay tracker is unavailable.
- **Revocation checks** are enforced against the revoked-key set carried in the trust-anchor bundle.
- **Chain checks** validate counter monotonicity and previous-hash linkage. Out-of-order or forked chains are surfaced as chain-axis failures.
- **Schema validation:** CBOR input is decoded with a deterministic-only decoder that rejects non-shortest-form, indefinite-length, trailing-byte, duplicate-map-key, and out-of-bounds input.
- **Error messages avoid embedding secret material.** Error text describes structural and policy conditions; it does not echo secret-key bytes or trust-anchor private fields. Stack traces are not exposed to end users by default.
- **Normal public-input validation remains intentionally descriptive.** Validation errors on public inputs (bundle JSON shape, hex encoding, length checks) are intended to be helpful for developers and do not constitute a side-channel leak.

## Package and release posture

- **Package publication is not authorized** until the dedicated release path lands. No package in this workspace has been published to npm.
- **Generated artifacts must be checked before publication.** The CLI bundle (`packages/cli/dist/cli.js`) is committed as a deterministic build artifact; any deviation in regenerated output is treated as a publication blocker.
- **Package metadata gaps remain tracked separately.** Manifest fields such as `repository`, `bugs`, `homepage`, `description`, `keywords`, and `engines` are recommended before publication and are tracked outside this file.
- **Dependency changes require review and validation.** Cryptographic and build-toolchain dependencies are pinned to exact versions in `package.json` and to integrity hashes in `pnpm-lock.yaml`. Bumping any of those requires a documented review.
- **Users should verify package provenance before deployment.** When publication does land, consumers should pin to a specific version, verify the tarball against the published integrity hash, and treat any unsigned mirror as untrusted.

## No guarantee or certification claim

- This policy is **not a formal security assessment.** It describes the maintainers' posture and intent; it does not certify the substrate.
- **blackbox is not externally audited yet.** No external security review of blackbox has been completed.
- **No certification or compliance claim is made by this file.** Reference to compliance materials in `docs/compliance/` is descriptive, not a certification claim. blackbox by itself does not make a deployment legally or regulatorily sufficient.
- **No guarantee of vulnerability-free operation.** Cryptographic substrates can carry latent issues. The maintainers fix what they learn about; they cannot guarantee what they have not yet learned about.
- **Users must run their own security review before production deployment.** Treat this policy as one input among many, not as a substitute for independent evaluation.

## Related documents

- [THREAT-MODEL.md](THREAT-MODEL.md) — public threat model: assets, trust boundaries, threat actors, in-scope and out-of-scope risks.
- [README.md](README.md) — project overview, install, and the five-minute demo walkthrough.
- [SCHEMA.cddl](SCHEMA.cddl) — CDDL schema for the public receipt and bundle envelope shapes.
- [docs/compliance/](docs/compliance/) — descriptive compliance narratives. These describe alignment with public standards; they are not certification claims.
