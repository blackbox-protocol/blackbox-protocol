# FAQ

> **Scope of this release (Black Box Protocol v1.0.1).** Shipped: `@blackbox/core`, the `blackbox` CLI, `@blackbox/verify`, `@blackbox/repro` and the MCP server (`@blackbox/mcp-server`) with four read-only tools: `inspect_receipt`, `verify_receipt`, `check_replay` and `check_chain`. **Not in this release:** the Gate (`@blackbox/gate`), the connectors (AI-agent, GitHub Actions and HTTP), the transparency-log package and the `evaluate_gate` tool. Sections below that describe those components document the wider codebase; they are not part of v1.0.1.

Plain-English answers to common questions about blackbox. For deeper material see [THREAT-MODEL.md](THREAT-MODEL.md) and [SECURITY.md](SECURITY.md).

## What is blackbox?

blackbox is a TypeScript/JavaScript substrate for signing, verifying, inspecting, cosigning, chaining, replay-protecting, gating, and schema-validating tamper-evident receipts of structured software actions. It produces **independently reviewable records** of what happened, who attested to it, the time the signer stated, and under what verification result. That time is written by the signer and checked only for format, so a receipt alone does not establish when the action happened. It is intended for software-action provenance and verification workflows where a downstream reader needs to re-run the verification on the same inputs and reach the same verdict.

## What problem does blackbox solve?

Software actions (CI builds, HTTP calls, AI-agent decisions, multi-party reviews) frequently leave receipts that are easy to forge, easy to drop, and hard to verify after the fact. blackbox offers:

- **Structured action receipts.** A canonical CBOR shape with explicit signed fields for issuer, key version, timestamp, nonce, counter and trust-anchor bundle version, plus optional stream id, receipt kind and previous-receipt hash; the receipt's content hash is computed from it, not carried in it.
- **Deterministic verification records.** Re-running verification on the same bytes produces the same per-axis verdicts and the same composite verdict.
- **Replay checks.** A replay axis flags nonce reuse or counter regression against per-context tracker state.
- **Key revocation checks.** A revocation axis fails verification when the signing key is listed as revoked in the supplied trust-anchor bundle.
- **Multi-signer verification.** A COSE_Sign envelope can carry several signers; each signer is evaluated independently and the caller chooses how to combine the results.
- **Gate enforcement: not distributed in v1.0.** The `@blackbox/gate` enforcement package is not in this release; verifying a receipt confers no authority to execute any action.
- **Developer-facing inspection and reproducibility.** A CLI (`inspect`, `verify`) lets a reviewer pull apart a receipt and confirm what the verifier saw.

## What does blackbox not do?

blackbox is a substrate, not a security product. In particular:

- It **does not replace key custody.** You are responsible for where your secret keys live and how they get rotated.
- It **does not replace deployment controls.** It does not configure your servers, your firewalls, or your secrets vault.
- It **does not replace access control.** It signs whatever the caller hands it; deciding who may invoke the signer is your responsibility.
- It **does not replace secure transport.** Wrapping calls in TLS, signing message-queue payloads at the transport layer, and rotating session credentials are all outside scope.
- It **does not prove the surrounding application is safe.** A correct receipt for a bad action is still a bad action.
- It **does not make legal, regulatory, or certification claims.** Reference to public standards in `docs/compliance/` is descriptive; nothing in this repository certifies a deployment.
- It **does not claim formal runtime constant-time behavior.** JavaScript runtime timing behavior is not asserted to be constant-time.
- It **does not claim a formal security assessment.** No external security review has been completed.

## Is blackbox externally audited?

**blackbox is not externally audited yet.** Users should run their own review before production use.

- [SECURITY.md](SECURITY.md) explains how to report a suspected vulnerability, what to include in a report, and what disclosure expectations the maintainers can and cannot make.
- [THREAT-MODEL.md](THREAT-MODEL.md) explains the in-scope and out-of-scope risks and the assumptions the substrate makes about the environment it runs in.

## Is blackbox published to npm?

Not yet. npm publication is **deferred** until the dedicated release path lands. Specifically:

- No package in this workspace has been published to npm.
- Users embedding the source directly should pin to a specific commit hash and verify integrity through their own supply-chain controls. Treat current packages as **pre-release** unless a release is explicitly published through the dedicated release path.
- Package provenance should be verified before deployment: pin the version in your own lockfile, verify the tarball against the published integrity hash, and treat any unsigned mirror as untrusted.
- **`@blackbox/gate` is not distributed in v1.0.** Neither its source nor a package is in this release.

## What is @blackbox/gate? (not distributed in v1.0)

`@blackbox/gate` is the optional enforcement package of the wider codebase; it is not distributed in v1.0. It evaluates verification results plus policy inputs and produces a signed allow receipt on the allow path or throws a `GateDenialError` carrying a signed deny receipt on the deny path. Key points:

- It is **optional.** The verifier surface in `@blackbox/core` runs without the gate; the gate is a thin enforcement layer on top of the verifier verdict.
- It can **issue signed denial receipts** with closed-schema payloads, so a deny decision is itself a verifiable artifact.
- Its **publication is deferred.** As with the other workspace packages, it has not been published to npm.
- Downstream users must **review gate policy behavior** before relying on enforcement. The gate enforces whatever policy the caller wires up; a policy that authorizes everything will produce allow receipts for everything.

## What is the browser bundle status?

`@blackbox/core` ships a browser-compatible bundle that is **dev-only for the initial launch.** Concretely:

- The bundle is useful for development, demos, and source-visible review in a browser context.
- **Generated artifacts must be checked before publication.** The CLI bundle is committed as a deterministic build artifact and any deviation in regenerated output is treated as a publication blocker. The same posture applies to the browser bundle when its publication posture moves forward.
- **Browser use does not change the threat model or security policy.** The same disavowals about external review, constant-time behavior, and certification apply whether the substrate is loaded in Node or in a browser.
- **Production browser deployment requires downstream review.** Treat browser embedding as out of scope until a dedicated bundle hardening step lands.

## What cryptography does blackbox use?

- `@noble/ed25519@2.1.0` — Ed25519 signing, verification, and public-key derivation.
- `@noble/hashes@1.5.0` — SHA-256 and SHA-512.
- ES256 and ESP256 (ECDSA over P-256 with SHA-256) check signatures with an in-repository verifier in plain BigInt arithmetic (`packages/core/src/p256.ts`) that has no dependency beyond `@noble/hashes`. It handles public data only and makes no constant-time claim. P-256 signing is supplied by the caller; the CLI and the node-only helper use `node:crypto`.
- There is **no alternate Ed25519 backend** in the substrate. Any change to the cryptographic backend will be announced via a documented backend transition and will trigger a revisit of [THREAT-MODEL.md](THREAT-MODEL.md).
- **JavaScript runtime timing behavior is not asserted to be constant-time.** Upstream `@noble/ed25519` targets algorithmic-level constant-time behavior and explicitly disclaims bit-level guarantees on JavaScript; the substrate inherits that posture without strengthening it.

## What is a receipt?

A receipt is a structured record of a software action. In blackbox terms:

- It is **signed by an issuer key** using Ed25519 (default) or ECDSA P-256 (ES256 / ESP256) inside a COSE_Sign1 envelope (or COSE_Sign for multi-signer).
- It **includes the payload and the verification fields** in its signed header: issuer ID, key version, bundle version, counter, nonce, timestamp, and optionally stream id, receipt kind and previous-receipt hash. Its content hash is computed from the receipt (`receiptContentHash`), not carried in it.
- It can be **inspected** (with the CLI `inspect` command) and **verified** (with the CLI `verify` command or the library `verifyAttestation` surface).
- It is **tamper-evident, not tamper-proof.** A modified receipt will not verify; nothing prevents an attacker from generating new well-formed receipts under keys they control. The verifier's job is to surface the result; deciding which issuers to trust is the caller's job.

## What is replay protection?

Replay protection is one axis the verifier evaluates:

- The verifier **checks whether a nonce or counter has already been used or moved backward** for the relevant context.
- The check **depends on durable replay tracker state.** If the tracker forgets, replay is no longer detected.
- **Callers are responsible for choosing trustworthy storage** for tracker state (a transactional store, an append-only log, a signed checkpoint, etc.).
- **Tracker unavailability is treated as fail-closed where enforcement depends on replay state.** The gate's strict mode refuses to issue an allow receipt if the replay tracker cannot answer.

## How does key revocation work?

- Verification uses **revocation data supplied by the caller or the verification bundle.** The trust-anchor bundle carries a revoked-key set; verification fails on the revocation axis when the signing key is in that set.
- **Revoked keys should fail verification according to the verification rules.** Composite verdict is derived from the per-axis verdicts; a revocation-axis failure makes the composite verdict fail.
- **Callers are responsible for distributing updated revocation data.** A bundle that does not list a revoked key will not surface that revocation; bundle freshness is a caller concern.
- **Old receipts may still exist**, but verification reflects the supplied revocation state at verification time, not at issuance time.

## What is multi-signer verification?

- blackbox **supports cosigning and threshold-style verification flows** via the COSE_Sign envelope (multi-signer cousin of COSE_Sign1).
- It **evaluates signer material in structured form**, so a multi-signer envelope returns a per-signer verdict that the caller can combine.
- **Malformed signer slots are represented without exposing secret material.** A signer that fails to parse surfaces as a structural failure on that slot; it does not leak bytes into the error path.
- **Downstream users must choose their own threshold and authorization policy.** blackbox surfaces signer verdicts; it does not decide whether two-of-three or three-of-five is enough for your use case.

## What are transcripts?

Transcripts are **deterministic verification/adjudication records.** Specifically:

- They are intended to **help downstream reviewers reproduce outputs.** Given the same input bytes and the same verifier configuration, the transcript reproduces byte-identically.
- They are **independently reviewable**: a third party can re-run the verification against the same bytes and reach the same per-axis verdicts.
- They are **not a certification or compliance claim.** A transcript is a record of what the verifier saw and decided; it is not a statement that the underlying action is correct, legal, or sufficient for a regulatory regime.

## What are connectors? (not distributed in v1.0)

Connectors are **boundary adapters for structured input events.** The wider codebase has three (GitHub Actions builds, HTTP requests, and AI-agent decisions); none is distributed in v1.0. In every case:

- They **validate input shape** before handing data to the signer or verifier. Unknown keys, wrong types, and missing required fields fail closed.
- They **operate on references and hashes where applicable.** The connector does not copy entire request bodies into the receipt; it carries digests and identifiers and leaves the underlying object out of band.
- They **do not replace trust in external systems.** A connector receipt confirms what the connector observed and how it shaped the event; it does not vouch for the truthfulness of the upstream system.

## How should vulnerabilities be reported?

- **Use `security@blackboxprotocol.dev`** (private) for security reports; `hello@blackboxprotocol.dev` is for methodology disputes.
- **Do not include production secrets, private keys, live credentials, or sensitive third-party data** in a report.
- **Use synthetic proof-of-concept data.** Live keys and real-world signed receipts from production systems should not be attached.
- **Avoid public disclosure** before the maintainers have had a reasonable opportunity to review.

[SECURITY.md](SECURITY.md) carries the full reporting policy.

## Where should I start?

- [README.md](README.md) — project overview, install, reproduction and receipt checking.
- [THREAT-MODEL.md](THREAT-MODEL.md) — assets, trust boundaries, in-scope and out-of-scope risks.
- [SECURITY.md](SECURITY.md) — security policy, vulnerability reporting, disclosure expectations.
- [SCHEMA.cddl](SCHEMA.cddl) — CDDL schema for the public receipt and bundle envelope shapes.
- [docs/compliance/](docs/compliance/) — descriptive compliance narratives. These describe alignment with public standards; they are not certification claims.
