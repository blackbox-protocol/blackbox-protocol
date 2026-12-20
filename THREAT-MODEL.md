# Threat Model

> **Scope of this release (Black Box Protocol v1.0.1).** Shipped: `@blackbox/core`, the `blackbox` CLI, `@blackbox/verify`, `@blackbox/repro` and the MCP server (`@blackbox/mcp-server`) with four read-only tools: `inspect_receipt`, `verify_receipt`, `check_replay` and `check_chain`. **Not in this release:** the Gate (`@blackbox/gate`), the connectors (AI-agent, GitHub Actions and HTTP), the transparency-log package and the `evaluate_gate` tool. Sections below that describe those components document the wider codebase; they are not part of v1.0.1.

blackbox is a source-visible TypeScript / JavaScript substrate for issuing, verifying, inspecting, cosigning, chaining, replay-protecting, gating, and schema-validating tamper-evident receipts of structured software actions. This document describes what blackbox does and does not protect, the assumptions it makes about its environment, the threats it addresses inside the library boundary, and the responsibilities it leaves to the integrator.

This is a living document. It will be revisited whenever the cryptographic backend changes, when publication posture changes, when the gate package's publication status changes, when the browser bundle moves out of dev-only posture, or when connector scope expands.

## Scope

blackbox is the cryptographic substrate. It models:

- **Receipt signing** — issuing an RFC 9052 COSE_Sign1 envelope over a payload (deterministic for Ed25519; an ES256 / ESP256 signature is not, see Signature algorithms below), with protected headers that pin the algorithm, issuer key id, nonce, counter, timestamp, bundle version, and optional stream / receipt-kind / previous-hash chain link.
- **Receipt verification** — evaluating a receipt across seven independent axes (cryptographic, semantic, authorization, temporal, revocation, replay, chain) in a fixed order with no short-circuiting. Every axis emits its own verdict and structured failure codes.
- **Signature algorithms** — single-signer receipts accept EdDSA (-8), ES256 (-7) and ESP256 (-9). The algorithm label sits in the signed protected header and the verifier requires a bundle key of the matching form (32-byte Ed25519, or 65-byte on-curve P-256 point), so a receipt cannot be re-labelled to another algorithm and a key cannot be used under the wrong one. The P-256 verifier is plain BigInt arithmetic over public data and makes no constant-time claim; signing is supplied by the caller. ECDSA signatures are not unique (the high-S twin also verifies, and a signer with a fresh nonce signs the same content differently each time), so receipt identity is `receiptContentHash` plus replay scope, never the envelope bytes. Multi-signer (COSE_Sign) receipts accept the same algorithms per signer, each signer stating its own algorithm in its signed sign_protected map, and the body algorithm must equal the body issuer's own signer algorithm. The gate's own decision receipts are EdDSA unless the gate signer is configured for ES256 or ESP256.
- **Transcript generation** — producing a deterministic, replayable record of a single verification execution that a third party can recompute byte-identically using the same code.
- **Replay protection** — single-step atomic record-and-decide tracker over `(issuer key id, stream id, nonce, counter)` tuples, fail-closed on missing tracker in strict mode.
- **Multi-signer verification** — COSE_Sign envelopes per RFC 9052 §4.1 with per-signer cryptographic and semantic axes and receipt-level authorization, temporal, revocation, replay, and chain axes.
- **Gate enforcement (optional package)** — `@blackbox/gate` exposes three modes for binding verifier verdicts to caller policy decisions, with signed allow and deny receipts. Publication is currently deferred. (Not distributed in v1.0.)
- **Connectors as boundary adapters** — small payload codecs for AI-agent actions, HTTP-request events, and GitHub-Actions builds. Each commits the underlying body or argument data by SHA-256 hash reference, not by embedding it.
- **Browser bundle** — `@blackbox/core` ships a browser-compatible bundle that is **dev-only for the initial launch**; production browser use is out of scope until a dedicated bundle hardening review lands.

## Non-goals

blackbox does not aim to replace, substitute for, or guarantee any of the following:

- It is **not a replacement for key management.** Key generation, storage, rotation, escrow, custody, hardware-backed storage, and destruction remain the integrator's responsibility.
- It is **not a replacement for deployment controls.** Image signing, supply-chain attestation, runtime isolation, sandboxing, and OS-level hardening are outside the library boundary.
- It is **not a replacement for access control.** The substrate enforces no identity, no role, and no authorization policy on its own; callers must decide and enforce who may sign, verify, or gate.
- It is **not a replacement for secure transport.** Receipt distribution, bundle distribution, and revocation distribution happen over channels the integrator chooses.
- It is **not a guarantee that upstream code or host environments are safe.** The substrate does not validate the runtime, the operating system, or the JavaScript engine it runs on.
- It is **not a formal security assessment.** No external security review of blackbox has been completed. blackbox is **not externally audited yet**.
- It makes **no claim of runtime constant-time behavior.** JavaScript runtime timing behavior is not asserted to be constant-time, and downstream users must not rely on side-channel resistance properties beyond what the upstream cryptographic packages describe.

## Agent identity and the limits of receipt evidence

A blackbox receipt records a signed software action. Receipt metadata can identify an issuer, a key version, and a signer as represented inside the receipt. That metadata is signed evidence about a software action; it is not a human-identity verdict and it is not legal identity proof.

### Threats

- **Misbinding signer metadata to a human or organization without external proof.** A receipt's issuer or signer field names the software actor that signed the receipt under a named key. Tying that field to a specific human or to a specific legal entity is outside the substrate; it requires external evidence the substrate does not provide.
- **Treating receipt verification as authorization approval.** A composite-true verdict means every axis that was evaluated returned the expected result against the configured policy; replay and chain can be `not_evaluated` when their required context is not supplied. It does not mean the host system is authorized to perform any downstream action. Authorization is the host's decision.
- **Treating adapter mapping output as protocol compatibility, credential validity, payment authorization, or payment execution.** Blackbox has experimental mapping-only adapter packages for some external draft specifications, developed separately and **not included in this release**. Those packages do not implement those specifications. They do not issue, verify, or sign credentials. They do not execute or authorize payments. They preserve the blackbox seven-axis verdict verbatim and attach explicit negative caveats. Treating their output as protocol conformance, credential validity, or payment authorization is a threat.

### Mitigations

- **Preserve the seven-axis verdict.** Connectors, adapters, and integrations should expose the per-axis detail end-to-end so an axis-level failure cannot be hidden behind a single boolean.
- **Keep host authorization external.** The host is responsible for deciding whether a verified receipt should result in any action.
- **Keep adapter caveats visible.** The experimental mapping-only adapter packages (not included in this release) embed negative caveats in every mapping output. Consumers should propagate those caveats into their own logs and reviews.
- **Require external identity, authorization, and compliance systems where needed.** Blackbox does not authenticate humans, does not replace identity providers, does not replace IAM, does not replace authorization systems, does not replace payment systems, and does not replace compliance programs. Use the appropriate external system whenever the use case requires it.

## Assets

The substrate touches the following assets, each with distinct sensitivity:

- **Signing keys** — Ed25519 32-byte secret seeds, or P-256 32-byte private scalars for ES256 / ESP256 receipts. Highly sensitive. Caller-managed.
- **Public keys** — 32-byte Ed25519 verification keys or 65-byte uncompressed P-256 points, distributed inside verification bundles.
- **Receipts** — COSE_Sign1 / COSE_Sign envelopes carrying signed payloads. Public artifacts once issued; integrity-protected by the signature.
- **Verification bundles** — version-pinned JSON documents listing authorized issuers, public keys, and revoked key ids. Public per integrator's distribution model; integrity expected to be enforced upstream of blackbox.
- **Transcripts** — deterministic CBOR records of a verification execution. Designed to be independently reviewable.
- **Replay tracker state** — caller-supplied storage holding `(issuer key id, stream id, nonce, counter)` observations. Integrity-critical for replay protection.
- **Revocation data** — caller-supplied lists of revoked key ids inside verification bundles.
- **Policy decisions** — caller-supplied allow / deny outcomes from the gate package, captured in signed allow or deny receipts.
- **CLI input files** — payload files, key files (hex), bundle JSON files, envelope files. Locally readable by the operator.
- **Connector input events** — caller-supplied structured action descriptions for the AI-agent, HTTP-request, or GitHub-Actions connectors. Bodies and arguments are referenced by SHA-256 hash, not embedded.
- **Package artifacts** — npm-publishable packages and the CLI bundle. Distribution is gated on the dedicated release path; npm publication is not authorized yet.

## Trust boundaries

| Boundary | Direction | Notes |
|---|---|---|
| Caller code → blackbox library | data in | All inputs treated as potentially malformed at the library edge. |
| Operator → CLI filesystem | data in | CLI reads bounded files via `statSync` before `readFileSync`; payload, key, bundle, and envelope files are caller-controlled. |
| Signer → Verifier | data out | The signer and the verifier share the canonical Sig_structure construction; the receipt itself is the trust artifact crossing the boundary. |
| Verifier → Replay tracker | mutation | The tracker is the integrator's storage; blackbox calls it only after the cryptographic and semantic axes pass so that invalid receipts cannot poison tracker state. |
| Policy caller → Gate package | callback | Modes 1.A and 2 require a policy callback; mode 1.B requires an allow-policy binding. A valid signature alone never authorizes action execution. |
| Connector input → Codec | data in | Each connector codec rejects unknown keys and validates field types; bodies / args are SHA-256 references only. | (Not distributed in v1.0.)
| npm registry → Consumer | package in | Package publication is gated on the release path. Consumers should pin versions and verify provenance through their own supply-chain controls. |
| Generated artifact → Consumer | data out | Generated CLI bundle is checked for determinism in the build; consumers should still verify the artifact they install matches the source. |

## Threat actors

- **Malformed receipt producer** — sends crafted CBOR, COSE envelopes, or protected-header maps to the verifier or inspect path.
- **Replay attacker** — re-submits a previously valid receipt, or submits a receipt with a regressing counter, or submits a new receipt under an old nonce.
- **Signer-key holder acting outside policy** — has access to a valid signing key but issues receipts the integrator's policy would deny. Out-of-policy issuance is detected at the gate layer, not at the cryptographic axis.
- **Compromised or stale verification bundle provider** — distributes a bundle with the wrong public keys, missing revocations, or outdated bundle version.
- **Connector input attacker** — supplies hostile structured input (unknown keys, wrong types, non-canonical timestamps, oversized payloads) to a connector codec. (Not distributed in v1.0.)
- **Package consumer relying on unsupported guarantees** — assumes external audit, certification, constant-time runtime behavior, or regulatory sufficiency that blackbox does not provide.
- **Local filesystem attacker outside the library boundary** — modifies key files, payload files, or bundle files on disk before blackbox reads them. Out of scope for the library; integrators must protect file paths the CLI consumes.
- **Dependency supply-chain attacker** — substitutes upstream packages or transitively introduces hostile code. Mitigated by lockfile pinning and by small, pinned cryptographic backends. Core's backends (`@noble/ed25519@2.1.0`, `@noble/hashes@1.5.0`) have no dependencies. pqsig's backend `@noble/post-quantum@0.7.1`, which the gate also uses through pqsig's pinned ML-DSA verifier, has three: `@noble/ciphers@2.4.0`, `@noble/curves@2.4.0` and `@noble/hashes@2.4.0`, and only `@noble/curves` has a dependency of its own (`@noble/hashes@2.4.0`). Every package in that closure is a `@noble` package pinned with its integrity hash in the lockfile; not fully eliminated.

## Assumptions

The substrate is correct only when these assumptions hold for the integrator's environment:

- Callers protect secret keys appropriately for their threat model (filesystem permissions, hardware-backed storage, secret stores, etc.).
- Callers choose trustworthy, durable replay-tracker storage and operate it consistently with their availability and integrity requirements.
- Callers distribute verification bundles through their own trusted channels and pin bundle versions so that stale bundles cannot reactivate revoked keys silently.
- Callers define and enforce authorization policy. blackbox provides the cryptographic envelope and the verification verdict; it does not decide who is allowed to issue what.
- Callers provide a secure runtime, filesystem, and transport context. The library assumes its host process is not compromised at the time of execution.
- The substrate uses `@noble/ed25519@2.1.0` and `@noble/hashes@1.5.0` as its current cryptographic backends. Backend changes will trigger a revisit of this document.
- JavaScript runtime behavior is not claimed to be formally timing-safe. Downstream users must not rely on constant-time guarantees beyond what the upstream packages describe.

## In-scope threats and controls

| Threat | Relevant surface | Control | Residual risk |
|---|---|---|---|
| Receipt tampering | `parseCoseSign1`, `parseCoseSign`, signature verification | Sig_structure reconstruction is byte-identical between issuer and verifier; signature verification fails on any payload or protected-header bit flip. | Caller must compare the received envelope's payload against any out-of-band ground truth they hold. |
| Signature substitution | Per-signer cryptographic axis | Each signer's signature is verified independently against the public key resolved from the bundle for the signer's declared key id; the body issuer must be present in the signatures array. | Key id collisions across separate issuers in the bundle are a misconfiguration the operator must prevent. |
| Malformed CBOR / COSE input | `decode`, `parseCoseSign1`, `parseCoseSign`, `parseProtectedHeaders`, depth cap | The deterministic CBOR decoder rejects indefinite-length items, non-shortest-form arguments, reserved additional info, non-canonical map ordering, trailing bytes, and inputs deeper than 1024 nested frames. COSE parsers reject non-empty unprotected maps, wrong array lengths, wrong byte lengths, and unsupported algorithms. | Adversarial inputs may still be expensive to parse up to the depth and length caps. |
| Replay of a previously valid receipt | `evalReplayAxis`, replay tracker contract | Single-step atomic `recordReplayAttempt` keyed on `(issuer key id, stream id, nonce, counter)`. Tracker is not called when the cryptographic or semantic axis has failed, so invalid receipts cannot poison state. Two in-process trackers are provided: an in-memory non-durable default and a file-backed tracker (`createFileBackedReplayTracker`) that uses atomic temp-then-rename plus a lock file for local-machine durability and local-process serialization. | Tracker durability and correctness across hosts remain the integrator's responsibility. The file-backed tracker assumes the underlying filesystem honors the atomic-rename semantics and process-liveness primitives this document describes; cross-host or distributed coordination requires a custom tracker. |
| Counter rollback | `evalReplayAxis`, temporal axis | Tracker rejects with `COUNTER_ROLLBACK` when a counter is not strictly greater than the last accepted value in scope. Temporal axis also checks counter regression against caller-supplied last-seen state. | Integrator must serialize concurrent verification against shared tracker state. |
| Revoked key use | `evalRevocationAxis`, bundle `revokedKeyIds` | Verifier emits `KEY_REVOKED` when the signer key id is present in the bundle's revocation set. | Stale bundle distribution can delay revocation; integrators must enforce bundle freshness. |
| Missing public key | `evalCryptographicAxis` | Verifier emits `PUBLIC_KEY_NOT_RESOLVED` if no key is bound for the declared signer key id; the cryptographic axis fails. | Integrators must keep verification bundles in sync with issued keys. |
| Stale verification bundle | Authorization axis bundle-version check | Verifier emits `ISSUER_NOT_AUTHORIZED` when the receipt's bundle_version does not match the bundle's bundleVersion. | Integrators must rotate bundle_version when authority changes. |
| Multi-signer threshold confusion | `verifyMultiSignerReceipt` | The receipt-level composite is the logical AND of every per-signer cryptographic and semantic verdict plus the receipt-level axes; the body issuer must self-sign. There is no implicit threshold logic in the substrate. | Integrators wanting threshold semantics must layer them on top of the per-signer verdict array explicitly. |
| Chain / linkage break | `evalChainAxis`, `prev_hash` handling | In strict and genesis modes, the chain axis compares the receipt's `prev_hash` against the caller-supplied `trustedPrevChainHeadHash` (or genesis shape) and emits `ORPHAN_RECEIPT`, `CHAIN_BROKEN`, or `PREV_HASH_MISMATCH` on disagreement. | Sequence verification across many receipts is the caller's responsibility; the substrate does not persist chain heads. |
| Inconsistent transcript replay | `buildVerificationTranscript`, deterministic CBOR | The transcript is the deterministic, replayable, independently reviewable record of a single verification execution; identical inputs produce a byte-identical transcript and `transcriptHash`. | Transcript meaningfulness depends on the receipt and bundle being identical between executions. |
| Gate policy denial handling | `@blackbox/gate` `execute`, `GateDenialError` | Allow path returns a signed allow receipt; deny path throws `GateDenialError` carrying a signed deny receipt whose payload is the closed-schema `{ "decision": "deny", "denial_code": "<code>" }`. Fail-closed when the verification context lacks a replay tracker. | Integrators must wire the gate signer to a valid bundle entry and surface deny receipts to downstream auditors and incident response. | (Not distributed in v1.0.)
| Caller-supplied gate signing key | `@blackbox/gate` `bootstrapGate` signer slot, `execute` request `gateSigner` | The gate's signing key is installed once per runtime at startup (`bootstrapGate` setup, second argument). A request's `gateSigner` is a claim: one that carries `secretKey`, `sign` or `verify` is refused before the replay tracker is reached; one whose `issuerId`, `keyVersion`, `alg`, `bundleVersion` or `publicKey` differs from the installed key is refused; with no key installed the gate refuses and signs nothing. | See "Gate signing-key posture": the limits listed there stay open. | (Not distributed in v1.0.)
| Caller-supplied decision inputs | `@blackbox/gate` `execute`, `deliverConnectorReply` | The policy, the mode 1.B allow binding, the delivery rules and the delivery evaluator are registered once per runtime at startup (`bootstrapGate`, arguments three to six); a request that carries any of them is refused before the replay tracker is reached. A mode 1.B request may only declare the registered binding by name and digest. The reply binding comes from the gate's own decode of the receipt (`result_hash`). | The rules and the evaluator still receive the record from the request's `decodePayload`; the diagnostic entry still accepts request-supplied policies (never authoritative); whoever controls startup chooses what is registered. | (Not distributed in v1.0.)
| Connector hostile input | Connector codec validation | Each connector defines a closed schema, rejects unknown keys, requires non-empty strings for required fields, enforces RFC 3339 UTC timestamp regex, and validates optional hash fields as 32-byte byte strings. Bodies and arguments are referenced by SHA-256 only. | Integrators must canonicalize the underlying body before hashing; the connector does not validate hash provenance. | (Not distributed in v1.0.)
| Package metadata / publication confusion | npm publication path | Publication is gated; `@blackbox/gate` publication is currently deferred. The CLI bundle is checked for deterministic rebuild. | Consumers must verify the package version and provenance independently before deployment. | (Not distributed in v1.0.)
| Dependency substitution | `package.json`, `pnpm-lock.yaml` | Core's cryptographic backends have zero transitive dependencies (`@noble/ed25519@2.1.0`, `@noble/hashes@1.5.0`); pqsig's `@noble/post-quantum@0.7.1` has three, all `@noble` (`@noble/ciphers@2.4.0`, `@noble/curves@2.4.0`, `@noble/hashes@2.4.0`); lockfile pins exact versions and integrity hashes. | Consumers must pin versions in their own lockfiles and verify provenance through their supply-chain controls. |
| Oversized input files | CLI bounded read | The CLI reads filesystem metadata via `statSync` before `readFileSync`; default cap is 64 MiB and is configurable per command via `--max-bytes`. Hex parsing has its own 8 192-character cap before allocation. | Excessively large files within the cap can still consume parser time up to the documented bounds. |
| Unsupported security assumptions by downstream users | Public documentation | `README.md`, `THREAT-MODEL.md`, and `docs/compliance/*` consistently hedge with "not externally audited yet" / "not a certification claim" language. | Downstream documentation is outside blackbox's control. |

## Out-of-scope risks

The following risks are real but are not in blackbox's threat model. Integrators must address them in their own environment:

- Host compromise of the process running blackbox (root takeover, kernel exploits, malicious kernel modules).
- Caller key leakage through memory dumps, swap, debugger attachment, side-channel attacks on the host machine, or theft of unprotected key files.
- Weak caller policy that allows out-of-policy receipts to be signed regardless of substrate hygiene.
- Unsafe downstream storage of receipts, transcripts, or replay tracker state (unencrypted at rest, no integrity protection, no retention controls).
- Malicious runtime — a tampered JavaScript engine, hostile module loader, or compromised package manager.
- Network-layer attacks outside the library — MITM on bundle distribution, hostile CDN serving a compromised CLI bundle, DNS hijacking of update channels.
- Embedding-application security headers and Content-Security-Policy for any browser hosting `@blackbox/core` in dev mode.
- Social and process failures outside the code boundary — phishing of key custodians, insider misuse, organizational misconfiguration.

## Verification posture

- **Deterministic serialization.** All CBOR encoding follows RFC 8949 §4.2.1 deterministic encoding requirements plus length-then-bytewise canonical map key ordering. Identical inputs produce byte-identical protected headers and payload encodings, and byte-identical Ed25519 envelopes. ES256 / ESP256 envelopes differ in their signature bytes on every signing when the signer draws a fresh random nonce, as the `@blackbox/core/es256-node` helper does through `node:crypto`; core's verdict computation stays deterministic.
- **Signature verification.** Sig_structure is reconstructed identically on the verifier side; Ed25519 verification is delegated to `@noble/ed25519`.
- **Schema validation.** Protected headers, signer-protected headers, connector payloads, and verification bundles all undergo closed-schema validation; unknown keys and wrong types are rejected.
- **Replay checks.** Strict-mode replay axis fails closed on missing tracker; legacy and inspect modes return `not_evaluated` with the documented code so that the composite vote remains principled.
- **Revocation checks.** Bundle-level `revokedKeyIds` membership is consulted on every receipt. The default rule that a receipt failing a verifier-local axis consumes no replay state (`packages/core/src/verifier.ts:600-614`, so a revoked caller's receipt uses up no nonce or counter) depends on revocation never failing open: a missing or unreadable revocation set refuses the receipt (`REVOCATION_EVIDENCE_MISSING` when absent, `REVOCATION_EVIDENCE_INVALID` when it is not a set, including a plain data object such as `{}`, owner ruling 29; never reported as `KEY_REVOKED`), as shown by `packages/gate/tests/c7-revocation-fail-closed.test.ts` and, at the gate decision, `packages/gate/tests/r29-revocation-gate-deny.test.ts`. (Not distributed in v1.0.)
- **Chain checks.** Strict and genesis modes evaluate `prev_hash` against caller-supplied trusted state; sequence and legacy modes return `not_evaluated` so that single-receipt callers are not forced into sequence semantics.
- **Transcript output.** The transcript is the deterministic, replayable, independently reviewable record of a single verification execution.
- **All-axis evaluation.** Every axis ALWAYS evaluates; no axis short-circuits another. Per-axis errors emit in a fixed canonical order with stable in-axis sub-ordering, so downstream readers can reason about verdicts deterministically.
- **No unsupported formal-security claim.** This document does not assert that the substrate has been formally verified, externally audited, or evaluated against any certification regime.

## Error-message posture

- **Structured failure codes.** Verifier emits `AxisError = { axis, code, message }` with a documented closed code vocabulary; gate denial emits one of four closed denial codes.
- **No secret material in normal error messages.** Length checks on secret-key material report only the observed length, never key bytes. No error path embeds raw secret material, raw payload contents, or raw signature bytes.
- **Public-input validation remains intentionally descriptive.** Field names, observed types, observed lengths, RFC 3339 timestamp strings, and key id pairs are embedded in errors because integrators need them to debug malformed input.
- **CLI reports `.message`, not stack traces.** The CLI's top-level fallback and every command's catch block expose only `err.message`. No stack trace is shown under any normal failure path.
- **The `inspect` command intentionally prints public protected-header data.** Algorithm, issuer id, key version, nonce (hex), counter, timestamp, and bundle version are the documented outputs of `blackbox inspect`. No cryptographic verification is performed by `inspect`; it is a structural viewer.

## Crypto and side-channel posture

- **Current crypto packages, by name and version:**
  - `@noble/ed25519@2.1.0`
  - `@noble/hashes@1.5.0`
- **Ed25519 sign / verify / public-key derivation** are delegated entirely to `@noble/ed25519`. blackbox-owned code performs length / type validation only; no secret-byte branching beyond that.
- **SHA-256** is used for receipt content hashes, envelope hashes, transcript hashes, and adjudication digests. **SHA-512** is bound synchronously to `@noble/ed25519` via `ed.etc.sha512Sync` for the synchronous signing and verification path.
- **No alternate Ed25519 backend.** The substrate does not negotiate, fall back, or accept caller-supplied alternate cryptographic implementations.
- **JavaScript runtime timing caveat.** JavaScript runtime timing behavior is not asserted to be constant-time. JIT compilation, branch prediction, cache effects, garbage collection pauses, and engine internals are outside the substrate's control.
- **No formal constant-time guarantee.** The substrate makes no formal constant-time guarantee. Upstream `@noble/ed25519` targets algorithmic-level constant-time behavior and explicitly disclaims bit-level guarantees on JavaScript; the substrate inherits that posture without strengthening it.
- **No claim of a formal side-channel assessment of blackbox itself.** A formal side-channel review of the substrate has not been performed.
- **Key-file cleanup has a JavaScript runtime limitation.** When the CLI reads a secret-key file, key-file contents may briefly exist in immutable or runtime-owned JavaScript objects before reaching the mutable buffer that blackbox overwrites. blackbox treats this as a known runtime limitation: cleanup covers mutable buffers controlled by this implementation, but it does not guarantee removal of every transient runtime copy.

## Gate signing-key posture (the Gate is not distributed in v1.0)

R-28: the gate signs decision receipts only with the key installed for its runtime at startup, never with a key a request supplies.
What this covers, and what it does not:

- **Covered:** a request cannot make the gate sign with a key of the caller's choosing. A request that carries signing-key
  material (`secretKey`, `sign` or `verify`) is refused, and the refusal does not consume the intent's replay slot. A request
  whose claimed identity or public key differs from the installed key is refused, naming the fields. A runtime with no key
  installed signs nothing.
- **One key per runtime.** The key is installed once per module instance, inside the `bootstrapGate` window, before
  `endGateStartup`. Rotating the gate key needs a new runtime; there is no in-place rotation.
- **The key lives in process memory.** The install copies the secret key into the gate's module state. Whoever controls the
  process at startup chooses the key; the gate does not attest where the key came from and offers no hardware-backed storage.
- **No pair check at install.** The install checks the key's shape (algorithm, lengths, the P-256 curve, `sign` present where
  required) and identity fields, but not that the secret key belongs to the public key. An inconsistent pair is refused when it
  is used (the signature does not check under the public key), not when it is installed.
  This is a recorded choice (operator ruling on W1f-06/CF-12), not an unstated assumption: installing an inconsistent pair
  succeeds at startup, and every request then fails closed at the use-time signer pre-flight (no receipt, no replay slot consumed).
- **No revocation or expiry of the gate's own key after install.** The gate does not consult the bundle's revocation set for its
  own key when it signs. A gate key revoked after startup keeps signing until the runtime ends; verifiers holding the updated
  bundle refuse those receipts.
- **The request still supplies the chain position** (`nextCounter`, `nextNonce`, `streamId`, `prevDecisionHash`,
  `timestamp`). The gate does not keep its own decision chain, so it can issue two decisions with the same counter and previous
  hash; since R30 NINTH a strict replay tracker refuses the second one (an equal counter is `COUNTER_ROLLBACK`). A verifier
  without such a tracker does not see it.
- **Other decision inputs are registered at startup** (ON1 holes 2 to 6): policy, mode 1.B allow binding, connector rules and
  evaluator; the reply binding is read from the gate's own decode. Still request-supplied: the payload decoder whose record the
  rules and the evaluator see, and the diagnostic entry's policies. R19 Phase 2 is ok since 43f5e786 (its controls now
  decide through the inputs registered at startup; its attack half is unchanged).

## Replay tracker posture

The substrate ships two in-process `ReplayTracker` implementations. Both share the documented single-step atomic `recordReplayAttempt` contract; they differ only in their persistence and concurrency boundaries.

- **In-memory default (`createInMemoryReplayTracker`).** Single-process, non-distributed, non-durable. State is discarded when the process exits. Intended for tests, reference verification, and single-process embedded runtimes.
- **File-backed (`createFileBackedReplayTracker(path)`, available from `@blackbox/core/replay-tracker-file`).** Persists state to a caller-supplied path on the local filesystem. Uses atomic temp-then-rename, `fsync` on the temporary state file before rename, best-effort directory `fsync` after rename, and a sibling lock file created with `openSync(..., "wx")` for cross-process serialization on the same host.

Counter rule (both trackers, R30 NINTH): within one replay scope (issuer key and stream), counters must strictly increase. A counter that is not greater than the highest accepted counter in scope is refused with `COUNTER_ROLLBACK`, an equal counter included; a scope with no accepted counter yet accepts any counter, 0 included. A stream is one issuer's sequence: concurrent issuers that share one stream will see some submissions refused (arrival order is not counter order), so each should use its own stream.

The file-backed tracker assumes:

- The underlying filesystem honors the atomic-rename semantics for files within the same directory (POSIX `rename(2)` and Windows `MoveFileEx` with `MOVEFILE_REPLACE_EXISTING` both provide this for the documented platforms).
- The OS exposes a working process-liveness probe via `process.kill(pid, 0)` for stale-lock detection. PID reuse is mitigated by a configurable stale-lock age threshold but is not eliminated.
- The caller does not concurrently access the state file or the derived `*.tmp` / `*.lock` files outside the tracker's protocol.

The file-backed tracker explicitly does not provide:

- distributed coordination across machines or replicas;
- defense against an adversary with arbitrary write access to the state file, the temp file, or the lock file;
- defense against an adversary who can suspend or stop the holder process to defeat liveness probes;
- guarantee that every transient runtime copy of tracker state is removed;
- legal, compliance, certification, external-audit, tamper-proof, audit-ready, or production-safety claims.

Cross-platform notes:

- **Directory `fsync`** is a POSIX-only semantic. On Windows, opening a directory for `fsync` raises errors that vary across runtime versions; the tracker treats this step as best-effort and silently skips it. The atomic rename remains the primary durability guarantee on Windows.
- **Stale lock detection** uses `process.kill(pid, 0)`, which is portable to both POSIX and Windows.

Cross-host or distributed deployments still require a custom `ReplayTracker` implementation backed by an external authoritative store; the substrate's in-process trackers make no such claim.

## Newline determinism posture

Generated evidence artifacts are byte-stable across host platforms with respect to line endings.

- **Canonical hashing.** `selfHash` is computed by `captureCounterexample` over a single-line canonical stringification of the artifact body. The canonical encoding is produced by `JSON.stringify`, whose output is independent of host `os.EOL`. The canonical string never contains an embedded raw LF or CR byte derived from the host.
- **JSON escape, not raw bytes.** Any CR / LF / CRLF / mixed line-ending sequence appearing inside a counterexample, context value, or any other field is encoded by `JSON.stringify` as the JSON escape sequence (`\r`, `\n`). It never reaches disk as a raw `0x0D` or `0x0A` byte inside a JSON string literal.
- **On-disk terminator.** The on-disk artifact written by `writeEvidence` uses a single trailing LF byte; no other LF is emitted outside `JSON.stringify`'s pretty-print indentation. Node.js `writeFileSync` with `{encoding:'utf8'}` does not perform line-ending translation, so the file ends with `0x0A` on every supported platform — including Windows, where this differs from the host's preferred CRLF convention. This is intentional.
- **Repo-level normalization.** A repository `.gitattributes` entry (`* text=auto eol=lf`) keeps source, scripts, documentation, and committed fixtures normalized to LF on every checkout, including on Windows working trees. This means inputs ingested from the working tree as text reach the substrate in their LF-normalized form.

Cross-platform notes:

- **CI matrix.** The `evidence` workflow runs the entire evidence suite, including the newline-determinism tests, on `ubuntu-latest`, `windows-latest`, and `macos-latest`. Each runner installs with the same frozen pnpm lockfile, runs the same per-package type-check + test gates, and uploads counterexample artifacts on failure under a runner-tagged name. The CodeQL static-analysis workflow remains on `ubuntu-latest` only (CodeQL's JavaScript/TypeScript analyzer's behavior does not depend on the host OS), and the nightly deep-fuzz workflow remains on `ubuntu-latest` only by default (the property-based, parser-fuzz, and differential / round-trip suites exercise platform-independent code paths and accumulate iteration count over time without per-PR CI-latency expansion). Cross-OS expansion of CodeQL and the nightly fuzz set remains an operator-reviewed exception tracked as a separate item.
- **Tests prove the invariant, not the platform.** The tests assert behavior of the substrate's own code paths under the documented Node.js + filesystem contracts. They do not assert the absence of host-level corruption (e.g., an editor that rewrites a committed fixture's line endings on save) or filesystem driver bugs.

The substrate does not claim audit-grade, certification-grade, legal-sufficiency-grade, tamper-proof, or production-safety-grade newline-handling behavior. The claim is the narrower one: under the documented Node.js + filesystem contracts on the CI-covered platforms, generated artifacts are byte-stable with respect to line endings.

## Test coverage posture

Branch coverage on a defined set of security-critical source files was measured with Node.js's built-in `--experimental-test-coverage` runner (see the branch-coverage entry in `CHANGELOG.md`). No tracked script, workflow or test runs that measurement today; repeating it means running the suite's `tsx --test` runner with that flag added, which requires no additional dependency.

Security-critical scope — the files that measurement covered:

- `packages/core/src/issuer.ts` — signing.
- `packages/core/src/verifier.ts` — verification.
- `packages/gate/src/gate.ts` — gate evaluation (measured in the wider codebase; the Gate is not distributed in v1.0).
- `packages/core/src/replay-tracker.ts` — in-memory replay tracker.
- `packages/core/src/replay-tracker-file.ts` — file-backed replay tracker.

Specific branch-coverage percentages are not published in this document: the repository does not currently commit a coverage artifact or a pinned coverage command that reproduces exact per-file figures from the tracked tree. The percentages can be regenerated on demand by running the security-critical test suites under Node.js's built-in coverage instrumentation. When the uncovered lines reported by the Node.js coverage runner are inspected, they fall into one category only:

- **TypeScript-only declarations.** The coverage reporter counts `interface` / `type` declaration regions and JSDoc-decorated readonly option fields as "uncovered lines" even though they emit no runtime code. These are inherent to the language and not exercisable from tests. Examples include the `FsLike` interface declaration in `replay-tracker-file.ts` and the `PRE_REPLAY_GATES` / `PRE_CHAIN_GATES` constant / `ReplayAxisValue` / `ChainAxisValue` type alias declarations in `verifier.ts`.

The branch-coverage numbers above are not a claim of audit-grade, certification-grade, formal-verification-grade, or production-safety-grade test coverage. They are a measured property of the present source tree against the present test suite under Node.js's built-in coverage instrumentation, and they may move as the source tree or test set evolves.

## Workflow security posture

blackbox's CI workflows live under `.github/workflows/`. This section records the substrate's workflow-security stance so reviewers can assess the supply-chain posture without inferring it from individual workflow files.

### Workflow inventory

- `evidence.yml` — runs the full type-check / test / browser-bundle matrix across Ubuntu, Windows and macOS on every push to `main`, every pull request targeting `main`, and on manual dispatch. Installs dependencies via `pnpm install --frozen-lockfile`.
- `codeql.yml` — runs GitHub CodeQL static analysis for JavaScript/TypeScript on every push to `main`, every pull request targeting `main`, and weekly on Monday 04:17 UTC.
- `nightly-deep-fuzz.yml` — runs the evidence package's property-based suite, parser-fuzz suite, and differential / round-trip suite on Ubuntu nightly at 05:23 UTC and on manual dispatch.
- `qualification.yml` — the release qualification run (Chair binding addendum section 14): manual dispatch only; on Ubuntu, macOS and Windows it installs with `pnpm install --frozen-lockfile`, runs `pnpm audit --audit-level=high`, builds every package and runs every package's test script plus the private test harness, recording each exit code so no failure hides another. The signed publication manifest records the qualification status, platforms and evidence applicable to this release.
- `fresh-computer-test.yml` — manually dispatched clean-install rehearsal of the public release example, separate from release qualification. On Ubuntu, macOS and Windows it installs with `pnpm install --frozen-lockfile` and runs `pnpm audit --audit-level=high`.
- The directory also holds `es2-disposable-windows.yml` and `site-content.yml`, which this inventory and the permissions list below do not yet describe.

### Dependency audit gate

`pnpm audit --audit-level=high` runs on every workflow run that installs workspace dependencies (`evidence.yml`, `fresh-computer-test.yml`, `nightly-deep-fuzz.yml`, `qualification.yml`). Any advisory at severity `high` or `critical` fails the workflow run. The CodeQL workflow does not install workspace dependencies and is exempt from the `pnpm audit` step; the exemption is intentional and documented here.

### Dependency update coverage

`.github/dependabot.yml` configures Dependabot for two ecosystems:

- `github-actions` ecosystem — weekly updates for workflow action versions.
- `npm` ecosystem — weekly updates for the workspace's runtime and development dependencies. blackbox uses pnpm; Dependabot's `npm` ecosystem supports pnpm lockfile updates.

### Action pinning posture

GitHub Actions versions in the workflow files are pinned to full commit SHAs, each checked against GitHub tag data when it was pinned. Each `uses:` reference cites the immutable commit SHA followed by an inline comment recording the corresponding stable release tag for maintainability; the SHA — not the comment — is what GitHub resolves at run time. The pinned set is:

- `actions/checkout` — `34e114876b0b11c390a56381ad16ebd13914f8d5` (v4.3.1)
- `pnpm/action-setup` — `b906affcce14559ad1aafd4ab0e942779e9f58b1` (v4.3.0)
- `actions/setup-node` — `49933ea5288caeca8642d1e84afbd3f7d6820020` (v4.4.0)
- `actions/upload-artifact` — `ea165f8d65b6e75b540449e92b4886f43607fa02` (v4.6.2)
- `actions/setup-python` — `a26af69be951a213d495a4c3e4e4022e16d87065` (v5.6.0)
- `github/codeql-action/init` — `dd903d2e4f5405488e5ef1422510ee31c8b32357` (v3.36.2)
- `github/codeql-action/analyze` — `dd903d2e4f5405488e5ef1422510ee31c8b32357` (v3.36.2)

Each SHA was checked at authoring time by querying GitHub's tag data via `git ls-remote --tags https://github.com/<owner>/<repo>.git refs/tags/<tag>`. For annotated tags (`pnpm/action-setup`, `github/codeql-action`), the peeled commit SHA — not the tag-object SHA — was used.

Dependabot's `github-actions` ecosystem coverage continues to surface action version updates after SHA pinning: Dependabot updates SHA-pinned actions by opening a pull request that rewrites the SHA to the latest stable release's SHA, with the release tag in the PR description. SHA pinning therefore does not block ongoing update review.

### Workflow permissions posture

Every workflow declares an explicit minimum `permissions:` block at the workflow level and repeats the minimum required set at the job level. The full per-workflow read/write set is:

- `evidence.yml` — `contents: read`.
- `codeql.yml` — `contents: read`, `actions: read`, `security-events: write`. The `security-events: write` permission is required to upload CodeQL analysis results to the repository's code-scanning surface.
- `nightly-deep-fuzz.yml` — `contents: read`.
- `qualification.yml` — `contents: read`.
- `fresh-computer-test.yml` — `contents: read`.

### Secrets posture

No workflow references repository secrets via the `secrets.*` context. The standard ephemeral `GITHUB_TOKEN` is implicitly available with the minimum permissions declared above. No workflow exposes a secret to pull-request runs from forks because no `secrets.*` reference exists.

### Static-analysis posture

CodeQL is configured as the substrate's primary static-analysis scanner. The CodeQL workflow analyzes the JavaScript/TypeScript code path with the `security-and-quality` query suite on every push to `main`, every pull request targeting `main`, and weekly. The severity threshold for failing the pull-request check on CodeQL alerts is operator-managed under the repository's code-scanning settings.

Semgrep is deferred as a secondary scanner. The deferral is recorded as an operator-reviewed exception to be reconciled at the substrate's final hardening reconciliation step. The deferral rationale: (1) CodeQL covers the same JavaScript/TypeScript surface as a single-scanner baseline, (2) adding a second third-party scanner now would expand the workflow's third-party action surface without obvious incremental coverage, (3) Semgrep can be reconsidered if CodeQL coverage proves insufficient against the substrate's specific failure modes.

### Deep-fuzz scheduling posture (evidence harness not distributed in v1.0)

In the wider codebase, a nightly workflow runs the evidence package's property-based, parser-fuzz, and differential / round-trip suites on Ubuntu Linux; neither the workflow nor the evidence package is distributed in v1.0. The nightly cadence accumulates total iteration count over time without increasing per-PR CI latency. The nightly workflow runs on Linux only by default; cross-OS expansion of the nightly fuzz set is tracked as a separate cross-OS workflow item rather than as part of this section.

### Provenance posture

blackbox does not currently publish to a package registry, and no publish workflow exists in the repository. npm provenance attestation is therefore deferred to the future publish workflow, when (if) it is added. The deferral is operator-reviewed and recorded as an exception to be reconciled at the substrate's final hardening reconciliation step.

### Production dependency pinning posture

Every entry in workspace package manifests' production `dependencies` block is pinned to an exact version. Development (`devDependencies`) entries are not subject to the exact-pinning requirement because they do not affect the substrate's runtime behavior for downstream callers. The two current production-dependency pins are `@noble/ed25519@2.1.0` and `@noble/hashes@1.5.0`, both inside `@blackbox/core`.

### Limitations

The workflow-security posture documented above is a snapshot. It is not a claim of audit-grade, certification-grade, formal-verification-grade, supply-chain-safety-grade, or production-safety-grade workflow security. Workflow files, scanner configurations, action pin granularity, dependency ranges, and exception lists may move as the source tree, scanner output, or dependency surface evolves.

## Connector input validation posture (connectors not distributed in v1.0)

The wider codebase has three packaged connectors (not distributed in v1.0) that bind a receipt schema to the substrate's signing and verification path: `@blackbox/connector-ai-agent`, `@blackbox/connector-http-request`, and `@blackbox/connector-github-actions-build`. Each connector exposes two public codec entry points — a `build<Schema>Payload(record)` that validates and serializes to deterministic CBOR and a `decode<Schema>Payload(bytes)` that decodes back to the typed record — plus connector-specific sign/verify helpers that delegate to the core's primitives.

The connectors are the substrate's outermost input boundary for caller-supplied receipt data. This section records the rejection / acceptance posture that the connector codecs enforce.

### Rejected input classes (fail closed with a typed connector error)

Every connector codec raises a connector-specific `Error` subclass (`AgentActionConnectorError`, `HttpRequestConnectorError`, `GitHubActionsBuildConnectorError`) on every rejected input. None of the rejected classes below produces a `RangeError`, `TypeError`, or unhandled exception:

- **Malformed CBOR.** Random byte sequences that do not parse as RFC 8949 CBOR are rejected with a `CBOR decode failed` message.
- **Non-map CBOR root.** Any CBOR value whose top-level type is not a map (arrays, scalars, deeply nested structures) is rejected with `payload root is not a CBOR map`.
- **Non-string keys.** Any map key that is not a CBOR text string (integer, byte string, etc.) is rejected with `payload contains a non-string key`.
- **Unknown keys.** Any map key outside the connector's closed schema is rejected with `payload contains unknown key`. The schemas are closed by construction; new fields require a connector-version change.
- **Missing required fields.** Each required field has an explicit `takeRequiredString` (or equivalent) check that rejects absence with `required field <name> is missing or not a string`.
- **Wrong-type fields.** A required field present at the correct key but holding a non-string CBOR value (number, byte string, bigint, boolean, `null`, map, array) is rejected with the same `is missing or not a string` message — the codec treats absence and wrong type as the same failure mode.
- **Empty required strings.** A required string field whose value is the empty string is rejected with `required field <name> is empty`.
- **Wrong-length optional hashes.** Optional hash fields (`*_hash`) that decode to a `Uint8Array` whose length is not exactly 32 are rejected with an explicit `must be 32 bytes (SHA-256); got <n>` message.
- **Non-conforming timestamps.** `request_timestamp` / `response_timestamp` / `started_at` / `completed_at` are matched against the RFC3339 UTC regex with a trailing `Z`. Any value not matching the regex is rejected with `must be RFC3339 UTC with trailing Z`.
- **Provider-literal violation.** `github-actions-build` rejects any `provider` value other than the exact string `"github_actions"`.
- **Empty Uint8Array payload.** `decode<Schema>Payload(new Uint8Array(0))` is rejected with `CBOR decode failed` because the empty buffer is not valid CBOR.
- **Truncated payloads.** Every prefix length of a valid payload (other than the full length) is rejected. The connector tests assert this exhaustively per connector.

### Accepted input classes (round-trip byte-faithfully)

The codecs are byte-faithful — they neither strip, normalize, nor truncate strings. The following classes therefore round-trip identity:

- **Embedded null bytes** inside required string fields (e.g. `"a\x00b"` is preserved).
- **Control characters** (U+0001..U+001F) inside required string fields.
- **Unicode normalization variants.** NFC (U+00E9) and NFD (U+0065 U+0301) representations of the same visible character round-trip distinctly; the codec does not normalize either way. Integrators who require a single normalization MUST normalize before calling `build<Schema>Payload`.
- **Large string fields.** The codecs do not enforce a per-field length cap. Integrators who need a length cap MUST enforce it before calling `build<Schema>Payload`.

### Test coverage of connector input validation

For every connector codec entry point the connector test suite runs both deterministic class-by-class tests and a deterministic random-fuzz loop seeded by a `mulberry32` PRNG:

- 13 deterministic class-by-class adversarial tests (one per rejected / accepted class above) per connector.
- 25,000 random `build<Schema>Payload` cases per connector that round-trip byte-identically.
- 25,000 random `decode<Schema>Payload` cases per connector that either succeed and round-trip or fail closed with the connector's typed error class.

That is 50,000 random fuzz cases per connector and 150,000 random fuzz cases across the three connectors. The PRNG seeds are constants in source so any failing input can be reproduced exactly from the seed and iteration index.

### Limitations

The connector input-validation posture documented above is a snapshot. It is not a claim of audit-grade, certification-grade, formal-verification-grade, or production-safety-grade input validation. The codec rejections cover the specific failure modes enumerated above; the rejection set may move as the schemas, the core CBOR decoder, or the test set evolves. Integrators are still responsible for any caller-side input policy not enforced by the codec (length caps, normalization, application-level character class restrictions).

## External COSE interop posture (harnesses not distributed in v1.0)

blackbox produces and consumes COSE_Sign1 envelopes per RFC 9052 §4.2 and COSE_Sign multi-signer envelopes per §4.1. To exercise the **compatible surface** against independent third-party implementations of the COSE standard, the wider codebase (not this release) has three isolated external interop harnesses under `packages/evidence/interop/`; they are not distributed in v1.0. The harnesses are pinned at exact versions and intentionally isolated from the npm dependency graph: they contribute nothing to `pnpm-lock.yaml` and add no blackbox runtime or devDependency.

### External implementation pins

- **go-cose** — `github.com/veraison/go-cose v1.3.0`, with `github.com/fxamacker/cbor/v2 v2.7.0` and `github.com/x448/float16 v0.8.4` transitive. Harness at `packages/evidence/interop/go-cose/` with its own `go.mod` and `go.sum`.
- **pycose** — `pycose==1.1.0` on Python 3.12, with `cbor2<6` pinned alongside because `cbor2>=6` returns CBOR arrays as immutable tuples and `pycose 1.1.0`'s `CoseMessage.decode` requires lists. Harness at `packages/evidence/interop/python-cose/` with its own `requirements.txt`. The runner is stdlib-only; no pytest dependency is introduced.
- **COSE-JAVA** — `com.augustcellars.cose:cose-java:1.1.0` on Java 21 LTS (Eclipse Temurin), with `net.i2p.crypto:eddsa:0.3.0` as the transitive Ed25519 provider. The harness registers `net.i2p.crypto.eddsa.EdDSASecurityProvider` with the JCE framework at test setup so `KeyPairGenerator.getInstance("EdDSA")` resolves. Harness at `packages/evidence/interop/cose-java/` with its own `pom.xml`.

### Compatible surface exercised

The harnesses exercise the **minimal COSE_Sign1 surface** (`COSE_Sign1_Tagged`, CBOR tag 18 per RFC 9052 §4.2), with:

- `alg = -8` (EdDSA per RFC 9053 §2.2) in the protected header
- empty unprotected header map
- embedded byte-string payload
- 64-byte Ed25519 signature over the `Sig_structure` per RFC 9052 §4.4 with empty `external_aad`

Per implementation the harness produces 380 in-harness vectors plus 30 cross-direction external→blackbox vectors that the in-tree `interop/external-generated.test.ts` verifies via blackbox's `parseCoseSign1` + `buildSigStructure` + `ed25519Verify`. The 380 in-harness vectors break down to: 250 positive COSE_Sign1 round-trips with varying payload sizes (1–64 bytes), 50 tampered-signature negatives that must verify-fail, 30 tampered-payload negatives that must verify-fail, 20 malformed-truncated negatives that must verify-fail, and 50 blackbox→external verifications consumed from a deterministic committed fixture under `interop/fixtures/blackbox-generated/`. Across three implementations the total is **1,140 in-harness vectors plus 90 cross-verifications**.

### Out of scope for external interop

The following blackbox-specific receipt semantics are **not** general COSE interop and are **not** exercised against the external implementations:

- the five receipt-level axes (authorization, temporal, revocation, replay, chain)
- the body-issuer-must-sign integrity rule (the multi-signer D5 invariant)
- blackbox-specific protected-header labels (`issuer_id`, `key_version`, `nonce`, `counter`, `timestamp`, `bundle_version`, `stream_id`, `prev_hash`, `receipt_kind`) — external implementations treat them as opaque CBOR map entries
- caller-owned threshold policy
- per-signer secret-key cleanup contract
- COSE_Sign multi-signer cross-implementation interop (the external harnesses test COSE_Sign1 only; multi-signer COSE_Sign cross-implementation interop is deferred to a future hardening pass)

### Limitations

The external COSE interop posture documented above is a **snapshot**. It is not a claim of audit-grade, certification-grade, conformance-grade, or production-safety-grade COSE interoperability. The harnesses cover the **compatible-surface only** — the minimal-tagged-COSE_Sign1 envelope with `alg = EdDSA`, an embedded payload, and an empty unprotected header — against three implementations at exact pinned versions on three host toolchains (Go 1.26.x, Python 3.12, Java 21 LTS / Temurin). Behavior under other versions, other COSE structures (COSE_Encrypt, COSE_Mac, multi-recipient COSE_Sign), other algorithms (ES256, RS256, HSS-LMS), other CBOR encoders, or other host toolchains is not asserted. The harness inputs are deterministic from fixed integer-constant seeds in source; any failing vector can be reproduced from the seed and the vector index.

This is **not** a certification, audit, compliance attestation, or claim of full RFC 9052 conformance. Integrators relying on cross-implementation COSE behavior are still responsible for their own conformance testing against the specific implementations, algorithms, and structures their integration uses.

## Time-source posture

blackbox is not a trusted time authority. Where receipts, verification inputs, or policy decisions include timestamps or time windows, callers are responsible for the trustworthiness of local clocks, external time sources, timestamp provenance, and deployment time policy.

Clock drift, inconsistent time sources, missing timestamp policy, or unavailable time inputs can affect verification or enforcement decisions. Time-related verification should be reproducible from supplied inputs where possible, but time policy remains an integration concern unless the caller supplies a specific policy to the verification or enforcement flow.

Receipt timestamps alone do not establish real-world occurrence, authorization, sequencing, legal sufficiency, or compliance sufficiency.

## Package and publication posture

- **Public subset of the workspace.** This release distributes the packages listed under "Public release scope" below. The Gate, the connectors, the transparency log, the referee engine and the evidence and interop harnesses are not distributed in v1.0.
- **Package publication is deferred where applicable.** No package in this workspace has been published to npm yet. The release path is the only authorized publication channel.
- **`@blackbox/gate` is not distributed in v1.0.** Neither its source nor a package is in this release.
- **Browser bundle is dev-only for the initial launch.** `@blackbox/core` ships a browser-compatible bundle that is currently labeled dev-only; production browser use is out of scope until a dedicated bundle hardening step lands.
- **Generated artifacts must be checked before publication.** The CLI bundle (`packages/cli/dist/cli.js`) is rebuilt as part of the standard test cycle and is expected to be deterministic across rebuilds.
- **npm publication is not authorized** until the dedicated release path is exercised by the maintainer. Consumers should not expect packages on npm before that step.

## User responsibilities

The substrate is correct only when integrators do their part:

- **Protect signing keys.** Use hardware-backed storage or equivalent for any production deployment. Restrict filesystem access on systems that hold key material.
- **Rotate keys and publish updated verification bundles.** When a key is rotated, increment `bundleVersion`, distribute the new bundle through your trusted channel, and ensure verifiers consume the new bundle promptly.
- **Operate replay-tracker storage durably.** Replay protection is only as strong as the integrator's tracker storage. Loss of tracker state allows replay; corruption of tracker state allows over-counting.
- **Review gate policy behavior before relying on enforcement.** The gate substrate provides the cryptographic envelope and the structured denial code; the policy decision is yours.
- **Verify package provenance before deployment.** Pin lockfile versions, check integrity hashes, and use your own supply-chain controls.
- **Run your own security review for production use.** This document is not a substitute for a project-specific security assessment by qualified reviewers.

## Change management

This threat model must be revisited when any of the following change:

- **Cryptographic dependencies change.** Any version bump to `@noble/ed25519` or `@noble/hashes`, any change of cryptographic backend, or any change to the SHA-512 binding.
- **Before npm publication.** Any move to publish any blackbox package to npm requires this document to be re-reviewed alongside `README.md`, `SECURITY.md`, and the relevant package manifest.
- **When gate publication posture changes.** Moving `@blackbox/gate` from deferred to published, or changing its mode set, requires a re-examination of the gate sections. (Not distributed in v1.0.)
- **When browser bundle posture changes.** Moving the browser bundle from dev-only to production-eligible requires a re-examination of the browser-bundle posture and a documented hardening pass.
- **When connector scope expands.** Adding a new connector or expanding an existing connector's schema requires the connector input-boundary sections to be revisited. (Not distributed in v1.0.)
- **When the verification axis set or replay / chain semantics change.** Any change to the seven-axis evaluation order, the documented failure-code vocabulary, the replay tracker contract, or the chain-mode matrix requires this document to be re-reviewed.

## Public release scope: S13 reconciliation (Part B, 30 Nov 2026)

This section reconciles the security contract with what the PUBLIC release candidate actually ships. Where it differs from an earlier section, this section states the shipped public scope. The earlier sections continue to describe the full private tree.

**Public entry points (shipped):**
- `@blackbox/core`: the receipt format implementation and the independent verifier (`verifyAttestation` and the documented public and experimental exports).
- The `blackbox` CLI: `verify`, `inspect`, `sign`, `cosign`.
- `@blackbox/verify`: re-check of referee result receipts (`recheck`), signed-plan and publication-manifest verification, the frozen-corpus loader.
- `@blackbox/repro`: the single-library reproduction runner for three pinned reference adapters (`@sd-jwt/core` 0.19.0, OWF `sd-jwt` 0.10.4, `@auth0/mdl` 3.0.1), and the cleared frozen corpora with their cross-check scripts.

**Not shipped, with no guarantee from them claimed in the public release:**
- the Gate (`@blackbox/gate`) and every Gate guarantee: installed trust, U2-d, U-22b, the chain journal, decision release, connector delivery; (Not distributed in v1.0.)
- the MCP `evaluate_gate` tool, not in this release (the MCP server itself ships, with four read-only tools);
- connectors;
- the referee engine and adapter fleet;
- the hosted service.

**Trust assumptions:**
- The public verifier checks a receipt against a trust bundle **the verifying party chooses and supplies**. Nothing in the public code authenticates where that bundle came from; deciding whom to trust is the verifier's responsibility.
- **Referee result receipts are signed with labelled TEST keys.** The keys are derived from public labels, so they give NO exclusive signing authority and do not establish authenticated publisher identity.
- Publication-manifest verification checks a signature by the Owner's dedicated publication key against a key and fingerprint published on an authenticated channel. Until that key exists and is verified (R1), no published result has authenticated publisher identity.

**What receipt verification establishes:**
- signature validity under the supplied key;
- payload bindings re-derived from the evidence (plan pin, recorder output, judge verdict, checker result);
- every pinned component re-hashed;
- the frozen corpus re-hashed against its recorded roots.

A component that is not present on the host makes the result INCOMPLETE, never PASS.

**Replay limitations:**
- A receipt that verifies is **not** an authorization to execute an action.
- The CLI and `verify_receipt` state **REPLAY NOT EVALUATED** whenever no replay state was checked.
- Replay protection exists only where a durable replay tracker is supplied. The public tools do not supply one by default.

**Reproduction tooling:**
- The runner executes third-party library code from pinned lockfiles. Run it only on corpus inputs you trust, under your own isolation.
- It prints NATIVE outcomes beside the published native and graded outcomes. These are different reporting methods. It derives no score.
- A native discrepancy is a defect to investigate, not a design property.

**Prohibited authority claims:**
- verifying is not authorizing;
- no EU certification, ARF compliance (0 direct obligations traced) or full ISO conformity;
- no guarantee beyond the tested scope;
- no confirmed vendor vulnerability.
