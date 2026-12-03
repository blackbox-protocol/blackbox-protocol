# Key Rotation and Revocation

> **Scope of this release (Black Box Protocol v1.0).** Shipped: `@blackbox/core`, the `blackbox` CLI, `@blackbox/verify`, `@blackbox/repro` and the MCP server (`@blackbox/mcp-server`) with four read-only tools: `inspect_receipt`, `verify_receipt`, `check_replay` and `check_chain`. **Not in this release:** the Gate (`@blackbox/gate`), the connectors (AI-agent, GitHub Actions and HTTP), the transparency-log package and the `evaluate_gate` tool. Sections below that describe those components document the wider codebase; they are not part of v1.0.

Public guidance for downstream users on how to think about key custody, key lifecycle, revocation data, verification bundles, and replay-state dependencies when using blackbox. Read alongside [THREAT-MODEL.md](THREAT-MODEL.md) and [SECURITY.md](SECURITY.md).

## Scope

- This document describes **public key lifecycle guidance for blackbox users**. It covers signer keys, verifier public keys, revocation data, verification bundles, and replay-state dependencies tied to key lifecycle decisions.
- It is **guidance for using blackbox safely, not a managed key service.** No part of this repository acts as a key custody service, a key distribution channel, or a revocation publication system.
- **blackbox does not custody private keys.** The substrate signs whatever 32-byte secret key bytes the caller hands it; storage, generation, and protection of those bytes are outside the substrate.
- **blackbox does not distribute keys or revocation state for users.** Public keys, trust-anchor bundles, and revoked-key sets are inputs the caller supplies at issuance and verification time. The substrate does not fetch, sync, or reload them.

## Responsibilities

- **blackbox verifies data supplied to it.** Receipts, trust-anchor bundles, revoked-key sets, and verification context are inputs; the verifier returns per-axis verdicts based on those inputs.
- **Callers are responsible for private-key custody.** Where the secret key bytes live, who can read them, and how they get rotated are caller concerns.
- **Callers are responsible for public-key distribution.** Verifiers cannot verify receipts against keys they do not have; getting public keys to the verifying side is the caller's job.
- **Callers are responsible for revocation-data distribution.** A revoked-key set that never reaches the verifier will not cause verification to fail.
- **Callers are responsible for durable replay tracker storage** when replay enforcement matters. The verifier checks replay state against tracker storage the caller provides.
- **Callers are responsible for deployment controls and access policy around signing keys** — file permissions, environment isolation, signing-host hardening, and reviewer access.

## Key identifiers

- Key identifiers should be **stable enough for verification records**. A receipt produced today should remain re-verifiable tomorrow against the same logical identifier.
- Key identifiers should **not expose secret material**. Treat identifiers as public.
- Key identifiers should **not encode private operational details**. An identifier that reveals tenant structure, internal queue names, or deployment topology has leaked information not required for verification.
- Key identifiers should **remain consistent across receipts and verification bundles**. A mismatch between the identifier in a receipt and the identifier in a bundle entry is a verification failure, not a lookup hint.
- **Malformed or missing key identifiers should fail closed** where verification depends on them. The verifier surfaces the failure on the cryptographic or semantic axis as appropriate; it does not guess.

## Signing keys

- Signing keys **authorize receipt issuance**. Anyone with the secret key bytes can produce a well-formed receipt under that identifier.
- **Losing control of a signing key can compromise trust in future receipts from that key** — and, depending on policy, can affect how earlier receipts under that key are interpreted.
- Signing keys should be **stored outside the receipt payload**. Receipts carry public identifiers and signatures, not secret key material.
- **Production deployments should use dedicated key custody controls outside blackbox** — HSMs, KMS, sealed signing services, or equivalent. blackbox accepts the key bytes; it does not protect them at rest.
- **Development keys should not be reused for production signing.** Mixing the two collapses the trust boundary between an experimental environment and a production trust anchor.

## Public-key distribution

- Verifiers need **trustworthy public keys or verification bundles**. A receipt cannot verify against a key the verifier does not trust.
- **A receipt alone should not be treated as proof that the issuer was authorized.** The verifier checks signature correctness; whether the signing identifier is authorized is a separate policy axis driven by the bundle.
- **Callers must decide how public keys are distributed, pinned, replaced, and retired.** Options include in-band bundle distribution, out-of-band manifest publication, lockfile-style pinning, signed bundle releases, or custom mechanisms; the right choice depends on the downstream environment.
- **Public-key changes should be recorded in operator-controlled deployment records outside blackbox.** A change-log entry, deployment ticket, or release note that documents which key was used for which range of receipts is generally more useful than reconstructing the timeline after the fact.

## Rotation model

- **Rotation means replacing a signing key or verification key material with newer key material.** The replacement may be planned or emergency.
- **Rotation should have a clear effective time or rollout boundary.** A rotation without a defined cutover is harder to reason about and harder to verify against.
- **Both old and new verification material may need to be available during transition.** Receipts produced under the old key continue to exist; verifiers that need to keep accepting them must keep the old public key reachable.
- **Callers should decide whether old keys remain accepted for old receipts, and must not decide it from the receipt's own `timestamp`.** The revoked-key set has no effective time: a key in the set fails every receipt it signed, and a key outside the set passes every receipt it signed. "Accept the old key for receipts signed before the cutover" cannot be enforced from the receipt itself, because the receipt's `timestamp` is written by whoever holds the signing key and the verifier checks only that it is well-formed; anyone still holding the old key can stamp a new receipt with a pre-cutover time. If old receipts must stay acceptable, decide which ones existed before the cutover from evidence the key holder does not control (for example their content hashes recorded at the time by a separate system you operate, a log or witness entry, or a cosignature by a different key), and accept only those.
- **Callers should avoid silent key replacement** where auditability or reproducibility matters. A silent rotation makes later verification of historical receipts harder to reason about.
- **Rotation should be tested before production use.** Confirm that the new key signs and verifies as expected, that the old key still verifies where required, and that the bundle update has propagated to the verifying side.

## Planned rotation

A typical planned rotation:

1. **Generate new signing key material outside blackbox** using your normal key-generation controls.
2. **Distribute the new public key or verification bundle through a trusted channel.** Confirm receipt at every consuming verifier before cutover.
3. **Update signing configuration** to point at the new key.
4. **Update verifier configuration** so the new public key is recognized.
5. **Preserve prior public keys** where old receipt verification is required.
6. **Record the rotation decision, effective time, and expected verifier behavior** in operator-controlled records.
7. **Run verification tests before removing old key material.** Sign a representative receipt with the new key, verify it under the updated bundle, verify a historical receipt under the preserved old key, and only then retire what should be retired.

## Emergency rotation

Use emergency rotation when a signing key **may be exposed, lost, misused, or no longer trusted**:

1. **Stop using the affected signing key.** Halt the signing surface that depends on it before doing anything else.
2. **Generate replacement key material outside blackbox.**
3. **Distribute replacement verification material** to every consuming verifier.
4. **Issue or update revocation data for the affected key** so verifiers refuse to accept it.
5. **Do not use the receipt's own `timestamp` to separate trusted receipts from suspect ones.** The timestamp is written by the signer, and the verifier checks only that it is well-formed; whoever holds the exposed key can write any time, including one before the suspected exposure, so a "created after the exposure" filter lets backdated forgeries through. Treat every receipt under the affected key as potentially attacker-signed unless evidence the key holder could not produce shows it existed before the exposure: for example its content hash recorded at the time by a separate system you control, a log or witness entry, or a cosignature by an unaffected key. Re-issue receipts that must remain usable under the replacement key, or reject them.
6. **Prefer fail-closed behavior where authorization cannot be established** during the response window. A receipt that cannot be authoritatively verified should not be treated as authorized.

## Revocation model

- **Revocation means telling verifiers that a key should no longer be accepted** under the supplied verification state.
- **blackbox verification depends on the revocation data supplied by the caller or verification bundle.** The substrate does not call out to a revocation registry; the trust-anchor bundle carries a revoked-key set, and verification checks against it.
- **Revoked keys should fail verification according to the verification rules.** The revocation axis fails when the signing key is in the bundle's revoked-key set; the composite verdict reflects that failure.
- **Old receipts may still exist** under a revoked key. Whether they remain usable for any downstream purpose is a caller policy decision, not a substrate decision.
- **Verification should reflect the revocation state supplied at verification time**, not at issuance time. A receipt that was valid when signed may verify differently after the signing key is revoked.
- **Revocation data must be distributed and retained according to downstream policy.** A revoked-key set that is dropped or replaced silently can produce verification decisions that disagree with the operator's intent.

## Revocation data

- **Revocation data should identify the revoked key** unambiguously. Use the same key identifier the verifier looks up.
- **Revocation data should include enough context for reproducible verification decisions** — the same input bytes plus the same revoked-key set should produce the same verdict at any later time.
- **Revocation data should avoid secret material.** Revocation data is intended to be circulated to verifiers; treating it as public is safer than treating it as private.
- **Revocation data should be versioned or otherwise traceable by the caller.** A bundle version, a content hash, or an operator-managed identifier helps later inspection.
- **Stale revocation data can produce stale verification decisions.** A verifier using an older bundle may accept a key that newer policy has revoked.
- **Missing revocation data should be treated as a policy decision by the caller, not as proof that no revocation exists.** Absence of revocation data is not a positive assertion that no key has been revoked.

## Verification bundles

- **Verification bundles can carry public key material and revocation information** plus authorization metadata.
- **Bundles should be built from trusted sources.** A bundle assembled from untrusted inputs is no more trustworthy than those inputs.
- **Bundles should be reviewed before deployment.** Spot-check the listed public keys against an independent record, confirm the revoked-key set matches operator intent, and confirm the authorized-issuer list reflects current policy.
- **Bundles should be kept consistent with signer authorization policy.** If a signer is no longer authorized, the bundle should reflect that — through removal from the authorized list, addition to the revoked-key set, or both, as appropriate.
- **Stale bundles can produce stale verification results.** A verifier pinned to an older bundle will reach decisions that disagree with newer policy.
- **Bundle updates should be tested with representative receipts** before being rolled out to all verifiers. A bundle that silently breaks verification for historical receipts is harder to recover from than one whose effect was checked first.

## Replay state and key lifecycle

- **Replay protection depends on durable replay tracker state.** The verifier checks nonce reuse and counter regression against caller-supplied tracker state.
- **Key rotation does not replace replay tracker integrity.** Rotating a signer does not reset the relevance of the replay tracker for receipts under the new key.
- **Revocation does not replace replay tracker integrity.** Marking a key revoked does not retroactively rewrite replay state for earlier-accepted receipts under that key.
- **Replay tracker reset or loss can affect enforcement decisions.** A tracker that forgets prior nonces or counters loses the basis for replay detection.
- **Callers should preserve replay state where continuity matters.** Durable storage, signed checkpoints, or equivalent mechanisms keep the tracker meaningful across restarts and migrations.
- **Enforcement should fail closed when replay state is required but unavailable.** The gate's strict mode refuses to issue an allow receipt when the replay tracker cannot answer; downstream wrappers should preserve that posture.

## Multi-signer and threshold use

- **Multi-signer flows may involve different keys with different lifecycle states.** One signer slot may carry a key that has been recently rotated; another may carry a key that has been revoked; another may be current.
- **Callers must define signer authorization policy.** blackbox surfaces per-signer verdicts; it does not decide which signers count toward a threshold.
- **Callers must define threshold policy.** Two-of-three, three-of-five, weighted, role-based, or anything else is a downstream policy decision.
- **A rotated or revoked signer may affect threshold evaluation.** A signer slot whose key is revoked under the current bundle should typically not count toward the threshold.
- **Malformed signer slots should not expose secret material.** A slot that fails to parse surfaces as a structural failure for that slot; it does not leak bytes.
- **Verification should report structured outcomes without leaking private key material.** Per-signer verdicts identify the signer by public identifier and the axis-level outcome, not by secret bytes.

## Gate enforcement

- **Gate enforcement depends on verification inputs, policy inputs, and caller configuration.** The gate is a layer on top of the verifier; it does not reach conclusions the verifier did not.
- **A gate decision should not be stronger than the key, revocation, bundle, and replay state supplied to it.** A gate that issues allow receipts against a stale bundle is making a decision against stale policy.
- **Signed denial receipts should reflect the verification and policy information available at decision time.** A deny receipt is a record of what the gate decided based on the inputs it had, not a permanent statement about future inputs.
- **`@blackbox/gate` is not distributed in v1.0.** Neither its source nor a package is in this release.
- **Downstream users must review gate policy behavior before relying on enforcement.** A policy that authorizes everything will produce allow receipts for everything; the gate enforces whatever policy the caller wires up.

## Recommended operational checklist

- **Separate development and production signing keys.** Never sign production receipts with development keys.
- **Protect private keys outside blackbox.** Use HSMs, KMS, sealed signing services, or equivalent controls.
- **Pin or otherwise control trusted public keys.** Decide how verifiers learn about new keys and how they retire old ones.
- **Document planned rotations** with effective time, scope, and expected verifier behavior.
- **Define emergency rotation criteria** before an emergency happens.
- **Distribute revocation data through trusted channels.** Confirm receipt at each verifier.
- **Test verification bundles before deployment** with representative receipts.
- **Preserve replay tracker state where enforcement depends on it.** Plan for restarts, migrations, and failovers.
- **Review gate policy before using enforcement.** A policy that authorizes everything is not a policy.
- **Run downstream security review before production deployment.** This document is guidance; it is not a substitute for independent review.

## Non-goals

- This document does **not define a universal key management policy.** Key management is environment-specific; this is guidance to inform decisions, not a one-size-fits-all standard.
- This document does **not provide managed key storage.** blackbox does not store, generate, distribute, or rotate private keys on behalf of users.
- This document does **not provide transport security.** TLS, message-queue security, and equivalent transport controls are outside the substrate.
- This document does **not replace access control.** Who may invoke signing and verifying is a caller concern.
- This document does **not certify a deployment.** Following this guidance does not make a deployment legally or regulatorily sufficient.
- This document does **not claim a formal security assessment.** **blackbox is not externally audited yet.**
- This document does **not claim JavaScript runtime behavior is constant-time.** Runtime timing behavior is not asserted to be constant-time.

## Related documents

- [README.md](README.md) — project overview, install, and the five-minute walkthrough.
- [THREAT-MODEL.md](THREAT-MODEL.md) — assets, trust boundaries, in-scope and out-of-scope risks.
- [SECURITY.md](SECURITY.md) — security policy and vulnerability reporting.
- [FAQ.md](FAQ.md) — plain-English answers to common questions.
- [SCHEMA.cddl](SCHEMA.cddl) — CDDL schema for the public receipt and bundle envelope shapes.
