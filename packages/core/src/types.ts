// SPDX-License-Identifier: Apache-2.0
// Type definitions for the cryptographic attestation substrate.

/**
 * Seven-axis validity verdict structure.
 * Boolean-collapse forbidden; per-axis verdicts must remain accessible.
 *
 * The original five axes remain `boolean`. The `replay` and `chain` axes are
 * `boolean | "not_evaluated"` — the sentinel `"not_evaluated"` is used when
 * the axis is intentionally not exercised (e.g., legacy receipts under the
 * default mode, missing tracker / chain-mode context in non-strict modes).
 * Composite vote treats `"not_evaluated"` as non-failing on both axes.
 */
export interface AxisVerdicts {
  readonly cryptographic: boolean;
  readonly semantic: boolean;
  readonly authorization: boolean;
  readonly temporal: boolean;
  readonly revocation: boolean;
  readonly replay: boolean | "not_evaluated";
  readonly chain: boolean | "not_evaluated";
}

/**
 * Composite verification result. Includes per-axis verdicts AND composite.
 * Composite MUST be computed only after all per-axis verdicts are logged.
 */
export interface VerificationResult {
  readonly axes: AxisVerdicts;
  readonly composite: boolean;
  readonly perAxisErrors: ReadonlyArray<AxisError>;
}

export interface AxisError {
  readonly axis: keyof AxisVerdicts;
  readonly code: string;
  readonly message: string;
}

/**
 * Key identifier.
 * Explicit version lineage; no opaque fingerprints.
 */
export interface KeyId {
  readonly issuerId: string;
  readonly keyVersion: number;
}

export function serializeKeyId(keyId: KeyId): string {
  return `${keyId.issuerId}:${String(keyId.keyVersion)}`;
}

/**
 * Trust anchor bundle.
 * Version-pinned root bundle with optional local-verification lookups
 * (`publicKeysByKeyId`, `revokedKeyIds`). Fields below are populated
 * synchronously by the caller for local/offline verification.
 */
export interface TrustAnchorBundle {
  readonly bundleVersion: number;
  readonly authorizedIssuers: ReadonlyArray<KeyId>;
  readonly publicKeysByKeyId?: ReadonlyMap<string, Uint8Array>;
  // R3: an absent or explicitly-undefined set is MISSING revocation evidence and cannot confirm
  // the revocation axis (Owner decision: stale/missing revocation evidence cannot confirm
  // authorization). An explicit empty set is valid evidence ("nothing revoked").
  readonly revokedKeyIds?: ReadonlySet<string> | undefined;
  readonly signatureScheme?: string;
  readonly envelope?: string;
  readonly serialization?: string;
  readonly hash?: string;
}

/**
 * Verification-time context.
 * Caller supplies the last-seen (timestamp, counter) tuple per issuer
 * for replay detection.
 *
 * Replay-axis additions:
 *   - `replayTracker`: optional pluggable tracker for the sixth verdict axis.
 *   - `replayMode`: controls behavior when the tracker is absent or the receipt
 *     is a legacy receipt without `stream_id`. Defaults to `"legacy"` for
 *     backward compatibility with existing five-axis callers.
 */
export interface VerificationContext {
  readonly currentTimestamp?: string | undefined;
  // Replay-state consumption policy (R repair B.5). Default "after-all-local-axes":
  // a receipt failing authorization, temporal or revocation does not call the tracker.
  // "after-signature-and-schema" restores the earlier behavior.
  // COSE_Sign1 tag-18 wire profile (R repair B.1). Default "untagged-only" (earlier behavior).
  readonly coseTagPolicy?: "untagged-only" | "tagged-or-untagged" | "tagged-only" | undefined;
  readonly replayConsumption?: "after-all-local-axes" | "after-signature-and-schema" | undefined;
  readonly lastSeenCounterByKeyId?: ReadonlyMap<string, bigint> | undefined;
  readonly lastSeenTimestampByKeyId?: ReadonlyMap<string, string> | undefined;
  readonly replayTracker?: ReplayTracker | undefined;
  readonly replayMode?: ReplayVerificationMode | undefined;
  // Chain-axis additions:
  //   chainMode: controls behavior of the seventh verdict axis. Defaults to
  //     "legacy" so pre-chain-axis callers see `chain = "not_evaluated"` and
  //     unchanged composite vote.
  //   trustedPrevChainHeadHash: caller-supplied predecessor receiptContentHash
  //     for strict single-receipt chain verification. Absent or null means the
  //     caller asserts no predecessor (genesis position).
  readonly chainMode?: ChainVerificationMode | undefined;
  readonly trustedPrevChainHeadHash?: Uint8Array | null | undefined;
}

/**
 * The verification context plus the ML-DSA verification function (GREEN-2 #35a), from the EXPERIMENTAL "@blackbox/core/ml-dsa"
 * subpath. This package holds no ML-DSA implementation; without the function an ML-DSA receipt fails the cryptographic axis
 * (ML_DSA_VERIFIER_NOT_SUPPLIED). The pinned one is `mlDsaReceiptVerifier` in @blackbox/pqsig. Staging, 28 Nov 2026 (API
 * manifest closure, with Blackbox 45): the field left the STABLE VerificationContext type; the verifier reads it at runtime
 * exactly as before (type visibility only, no behaviour change; the gate's held C2-CHAIR-B path still pins its own).
 */
export interface MlDsaVerificationContext extends VerificationContext {
  readonly mlDsaVerifier?: MlDsaVerifier | undefined;
}

/**
 * ML-DSA verification as the receipt profile uses it: pure ML-DSA.Verify (FIPS 204 Algorithm 3) with the EMPTY context
 * string, `alg` the COSE identifier (-48, -49 or -50), `message` the COSE Sig_structure bytes. Must return true only for
 * a valid signature and must not throw (a throw is treated as false).
 */
export type MlDsaVerifier = (alg: number, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) => boolean;

/**
 * Issuance input for an ML-DSA single-signer COSE_Sign1 receipt (alg -48 ML-DSA-44, -49 ML-DSA-65, -50 ML-DSA-87).
 * Same protected-header schema, Sig_structure and envelope as `issueAttestation`. `sign` receives the Sig_structure and
 * returns the ML-DSA signature (pure, empty context); `verify` is used to check it against `publicKey` before the
 * receipt is returned, so a wrong key or a wrong parameter set fails here and not at the verifier.
 */
export interface MlDsaIssuanceInput {
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly alg: number;
  readonly publicKey: Uint8Array;
  readonly sign: (message: Uint8Array) => Uint8Array;
  readonly verify: MlDsaVerifier;
  readonly nonce: Uint8Array;
  readonly counter: bigint;
  readonly timestamp: string;
  readonly bundleVersion: number;
  readonly payload: Uint8Array;
  /** S8-28: names the sequence this receipt belongs to (one ID for the whole sequence); required, no default. */
  readonly streamId: string;
  readonly receiptKind?: string | undefined;
  readonly prevHash?: Uint8Array | null | undefined;
  readonly emitTag18?: boolean | undefined;
}
/** The internal legacy entry's input: as MlDsaIssuanceInput, with `streamId` optional. Derived from the public type, never the reverse. */
export interface LegacyMlDsaIssuanceInput extends Omit<MlDsaIssuanceInput, "streamId"> {
  readonly streamId?: string | undefined;
}

/**
 * Issuance input. Forward-only: caller supplies the (timestamp, counter, nonce)
 * triple at issuance time. Caller is responsible for monotonicity.
 *
 * Optional `streamId` and `receiptKind` fields: receipts that supply `streamId`
 * participate in the sixth verdict axis (replay); receipts that omit it are
 * "legacy" and replay-axis evaluates to `"not_evaluated"` with
 * `LEGACY_STREAM_ID_MISSING`.
 */
export interface IssuanceInput {
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
  readonly nonce: Uint8Array;
  readonly counter: bigint;
  readonly timestamp: string;
  readonly bundleVersion: number;
  readonly payload: Uint8Array;
  /** S8-28: names the sequence this receipt belongs to (one ID for the whole sequence); required, no default. */
  readonly streamId: string;
  readonly receiptKind?: string | undefined;
  // Optional chain predecessor link. `undefined` produces a legacy / implicit-
  // genesis receipt (prev_hash key not emitted). `null` produces an explicit
  // genesis marker (prev_hash = CBOR null). 32-byte bytes produce a concrete
  // chain link (prev_hash = receiptContentHash of predecessor).
  readonly prevHash?: Uint8Array | null | undefined;
  // Optional COSE_Sign1 tag-18 emission (R repair B.7). `true` writes CBOR tag 18 (head byte 0xd2) in front of the
  // COSE_Sign1 array (RFC 9052 section 4.2) for outside COSE libraries; omitted, undefined or false gives the untagged
  // legacy form byte for byte. Not supported for multi-signer issuance (COSE_Sign): setting it there throws.
  readonly emitTag18?: boolean | undefined;
}
/** The internal legacy entry's input: as IssuanceInput, with `streamId` optional. Derived from the public type, never the reverse. */
export interface LegacyIssuanceInput extends Omit<IssuanceInput, "streamId"> {
  readonly streamId?: string | undefined;
}

/**
 * Issuance input for an ECDSA P-256 receipt (COSE alg ES256 -7 or ESP256 -9), single-signer COSE_Sign1.
 *
 * The package holds no private key for this algorithm: the caller supplies `sign`, which receives the
 * COSE Sig_structure bytes and returns the raw 64-byte r||s ECDSA signature over SHA-256 of those bytes.
 * `publicKey` is the signer's 65-byte SEC1 uncompressed point; issuance checks the returned signature
 * against it and refuses to emit a receipt that does not verify.
 * The node-only helper `@blackbox/core/es256-node` builds such a signer from a private scalar.
 */
export interface Es256IssuanceInput {
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly publicKey: Uint8Array;
  readonly sign: (message: Uint8Array) => Uint8Array;
  /** -7 (ES256, default) or -9 (ESP256). */
  readonly alg?: number | undefined;
  readonly nonce: Uint8Array;
  readonly counter: bigint;
  readonly timestamp: string;
  readonly bundleVersion: number;
  readonly payload: Uint8Array;
  /** S8-28: names the sequence this receipt belongs to (one ID for the whole sequence); required, no default. */
  readonly streamId: string;
  readonly receiptKind?: string | undefined;
  readonly prevHash?: Uint8Array | null | undefined;
  readonly emitTag18?: boolean | undefined;
}
/** The internal legacy entry's input: as Es256IssuanceInput, with `streamId` optional. Derived from the public type, never the reverse. */
export interface LegacyEs256IssuanceInput extends Omit<Es256IssuanceInput, "streamId"> {
  readonly streamId?: string | undefined;
}

// =============================================================================
// Replay tracker / sixth verdict axis types
// =============================================================================

/**
 * Replay scope — exactly (issuerKeyId, streamId).
 * Two receipts collide for replay purposes only if BOTH the issuer key id and
 * the stream id match. Cross-scope nonces and counters never collide.
 */
export interface ReplayScope {
  readonly issuerKeyId: KeyId;
  readonly streamId: string;
}

/**
 * Tracker-emitted rejection codes. These are the only three codes a tracker
 * may return. `LEGACY_STREAM_ID_MISSING` is a verifier-emitted code (not a
 * tracker code) reported when the receipt has no `stream_id`.
 */
export type ReplayRejectionCode =
  | "NONCE_REPLAYED"
  | "COUNTER_ROLLBACK"
  | "REPLAY_TRACKER_UNAVAILABLE";

/**
 * Verifier-mode for the replay axis.
 *   - "strict":  tracker absent / legacy receipt → replay axis FAILS
 *   - "inspect": tracker absent / legacy receipt → replay axis NOT_EVALUATED
 *                (does not flip composite)
 *   - "legacy":  legacy receipt → NOT_EVALUATED with LEGACY_STREAM_ID_MISSING
 *                (default; preserves pre-replay-axis caller behavior)
 */
export type ReplayVerificationMode = "strict" | "inspect" | "legacy";

/**
 * Atomic single-claim replay tracker.
 *
 * `recordReplayAttempt` is BOTH check and commit in one operation — there is no
 * separate "peek" step. This is required for verifier symmetry: an asymmetric
 * check/commit split would let issuer and external verifier observe inter-step
 * tracker state and produce non-symmetric verdicts.
 */
export interface ReplayTracker {
  recordReplayAttempt(
    scope: ReplayScope,
    nonce: Uint8Array,
    counter: bigint,
  ):
    | { readonly accepted: true }
    | { readonly accepted: false; readonly reason: ReplayRejectionCode };
}

// =============================================================================
// Chain axis / seventh verdict axis types
// =============================================================================

/**
 * Verifier-mode for the chain axis.
 *   - "sequence": chain verdict comes from the sequence verifier; single-
 *                 receipt callers using this mode get `"not_evaluated"`.
 *   - "strict":   single-receipt strict verification with caller-supplied
 *                 trusted predecessor hash.
 *   - "genesis":  single-receipt verification that the receipt is genesis-
 *                 shaped (prev_hash absent or null).
 *   - "legacy":   chain axis returns `"not_evaluated"` for any receipt; default
 *                 for pre-chain-axis callers.
 */
export type ChainVerificationMode = "sequence" | "strict" | "genesis" | "legacy";

/**
 * Chain-axis verifier-emitted rejection codes. These are the only four codes
 * the chain axis emits. Malformed chain fields (e.g., wrong-length byte string
 * in `prev_hash`) surface through the semantic axis as
 * `PROTECTED_HEADERS_PARSE_FAILED`, not through any chain code.
 */
export type ChainRejectionCode =
  | "ORPHAN_RECEIPT"
  | "PREV_HASH_MISMATCH"
  | "CHAIN_BROKEN"
  | "STREAM_ID_MISMATCH";

/**
 * Attestation envelope (COSE_Sign1).
 * Structure follows RFC 9052 §4.
 */
export interface AttestationEnvelope {
  readonly protectedHeaders: Uint8Array;
  readonly unprotectedHeaders: ReadonlyMap<number | string, unknown>;
  readonly payload: Uint8Array;
  readonly signature: Uint8Array;
}

// =============================================================================
// Multi-signer (COSE_Sign per RFC 9052 §4.1) types
// =============================================================================

/**
 * Input for a single cosigner participating in multi-signer issuance.
 *
 * `secretKey` and `publicKey` are 32-byte Ed25519 key material. `issuerId`
 * and `keyVersion` identify the cosigner's key for trust-bundle lookup at
 * verification time.
 */
export interface CosignerInput {
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

/**
 * Multi-signer issuance input.
 *
 * The body issuer is named by the inherited `IssuanceInput` fields. The
 * body issuer's signature is generated automatically and prepended to the
 * `signatures` array; additional `cosigners` produce further signature
 * blocks. The minimum signer count is therefore one (body issuer only).
 *
 * A multi-signer envelope with exactly one signer = body issuer is
 * semantically equivalent to a COSE_Sign1 envelope but is byte-distinct
 * (different Sig_structure context and signatures-array container).
 */
export interface MultiSignerIssuanceInput {
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
  readonly nonce: Uint8Array;
  readonly counter: bigint;
  readonly timestamp: string;
  readonly bundleVersion: number;
  readonly payload: Uint8Array;
  /** S8-28: names the sequence this receipt belongs to (one ID for the whole sequence); required, no default. */
  readonly streamId: string;
  readonly receiptKind?: string | undefined;
  readonly prevHash?: Uint8Array | null | undefined;
  readonly cosigners?: ReadonlyArray<CosignerInput> | undefined;
}
/** The internal legacy entry's input: as MultiSignerIssuanceInput, with `streamId` optional. Derived from the public type, never the reverse. */
export interface LegacyMultiSignerIssuanceInput extends Omit<MultiSignerIssuanceInput, "streamId"> {
  readonly streamId?: string | undefined;
}

/**
 * An Ed25519 signer in a mixed-algorithm multi-signer receipt (same key material as `CosignerInput`).
 */
export interface Ed25519SignerInput {
  readonly kind: "ed25519";
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

/**
 * An ECDSA P-256 signer in a mixed-algorithm multi-signer receipt (COSE alg ES256 -7 by default, or ESP256 -9).
 * As with `Es256IssuanceInput`, the package holds no private key: `sign` receives the COSE Sig_structure bytes and
 * returns the raw 64-byte r||s signature; `publicKey` is the 65-byte SEC1 uncompressed point, and issuance checks
 * the returned signature against it before any envelope is produced.
 */
export interface P256SignerInput {
  readonly kind: "p256";
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly publicKey: Uint8Array;
  readonly sign: (message: Uint8Array) => Uint8Array;
  /** -7 (ES256, default) or -9 (ESP256). */
  readonly alg?: number | undefined;
}

export type SignerKeyInput = Ed25519SignerInput | P256SignerInput;

/**
 * Mixed-algorithm multi-signer issuance input. `signer` is the body issuer; its algorithm is also the algorithm
 * written into the body protected header, and the verifier requires the two to match. `cosigners` may use either
 * algorithm. An all-Ed25519 input produces the same bytes as `issueMultiSignerAttestation`.
 */
export interface MixedMultiSignerIssuanceInput {
  readonly signer: SignerKeyInput;
  readonly cosigners?: ReadonlyArray<SignerKeyInput> | undefined;
  readonly nonce: Uint8Array;
  readonly counter: bigint;
  readonly timestamp: string;
  readonly bundleVersion: number;
  readonly payload: Uint8Array;
  /** S8-28: names the sequence this receipt belongs to (one ID for the whole sequence); required, no default. */
  readonly streamId: string;
  readonly receiptKind?: string | undefined;
  readonly prevHash?: Uint8Array | null | undefined;
}
/** The internal legacy entry's input: as MixedMultiSignerIssuanceInput, with `streamId` optional. Derived from the public type, never the reverse. */
export interface LegacyMixedMultiSignerIssuanceInput extends Omit<MixedMultiSignerIssuanceInput, "streamId"> {
  readonly streamId?: string | undefined;
}

/**
 * Per-signer verdict in a multi-signer verification result.
 *
 * The substrate splits axes for multi-signer receipts as follows:
 *   - cryptographic and semantic verdicts are per-signer (one entry per
 *     COSE_Signature block)
 *   - authorization, temporal, revocation, replay, and chain verdicts are
 *     receipt-level, evaluated against the body issuer (see
 *     `MultiSignerVerificationResult`).
 */
export interface PerSignerVerdict {
  readonly signerKeyId: KeyId;
  readonly cryptographic: boolean;
  readonly semantic: boolean;
  readonly perAxisErrors: ReadonlyArray<AxisError>;
}

/**
 * Multi-signer verification result.
 *
 * Axis split:
 *   - cryptographic and semantic axes are per-signer (one entry per signer
 *     in the `signatures` array)
 *   - replay and chain axes are receipt-level
 *
 * authorization, temporal, and revocation are receipt-level, evaluated
 * against the body issuer (chain owner). This split keeps the result
 * shape coherent and preserves single-signer semantics in the degenerate
 * one-signer case.
 *
 * `composite` is the conjunction of all per-signer cryptographic and
 * semantic verdicts plus the five receipt-level axes (treating
 * `"not_evaluated"` as non-failing on replay and chain, mirroring
 * `VerificationResult`).
 */
export interface MultiSignerVerificationResult {
  readonly perSigner: ReadonlyArray<PerSignerVerdict>;
  readonly authorization: boolean;
  readonly temporal: boolean;
  readonly revocation: boolean;
  readonly replay: boolean | "not_evaluated";
  readonly chain: boolean | "not_evaluated";
  readonly receiptPerAxisErrors: ReadonlyArray<AxisError>;
  readonly composite: boolean;
}

// ---- S8-28 step 5: the PUBLIC issuance inputs (above) require a stream ID; each Legacy* input, with streamId optional, is
// derived FROM its public type (API manifest closure: no public type depends on an internal one) and is taken only by the
// internal legacy entry (./legacy-issuance.ts), which the package exports map does not list.
