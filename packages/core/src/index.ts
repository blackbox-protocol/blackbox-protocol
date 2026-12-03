// SPDX-License-Identifier: Apache-2.0
//
// Public API surface — v0.1.
//
// Scope: signing primitives, verification primitives, inspection/parsing
// primitives, receipt + verdict types, key helpers, canonicalization helpers,
// replay-adjudication primitives.
//
// Session-management and registry wrappers (orchestration, persistence,
// topology, trust-anchor registry, operational verifier, transcript builder,
// external-verifier contract) live in "./internal.ts" as visible source,
// but are NOT reachable via any public package subpath in v0.1.

// --- Receipt + verdict types, key helpers, trust-anchor types ---------------
export type {
  AxisVerdicts,
  VerificationResult,
  AxisError,
  KeyId,
  TrustAnchorBundle,
  VerificationContext,
  IssuanceInput,
  Es256IssuanceInput,
  AttestationEnvelope,
  // Replay-axis surface
  ReplayScope,
  ReplayRejectionCode,
  ReplayVerificationMode,
  ReplayTracker,
  // Chain-axis surface
  ChainVerificationMode,
  ChainRejectionCode,
  // Multi-signer surface
  CosignerInput,
  MultiSignerIssuanceInput,
  Ed25519SignerInput,
  P256SignerInput,
  SignerKeyInput,
  MixedMultiSignerIssuanceInput,
  PerSignerVerdict,
  MultiSignerVerificationResult,
} from "./types.ts";
export { serializeKeyId } from "./types.ts";
// GREEN-12 Item 4: the one shared key_version / bundle_version domain (issuance, parsing, registry, gate signing, comparison).
export { VERSION_MAX, isVersionInRange, versionRangeProblem } from "./version-range.ts";

// --- Verification primitives -------------------------------------------------
export {
  verifyAttestation,
  parseEnvelope,
  composeVerdict,
} from "./verifier.ts";
// API manifest 4bf5cd8: the five per-axis evaluators are INTERNAL. They are reached through ./internal.ts (not a package export).

// --- Signing primitives ------------------------------------------------------
export {
  issueAttestation,
  issueEs256Attestation,
  issueMultiSignerAttestation,
  issueMixedMultiSignerAttestation,
  cosignAttestation,
  cosignMixedAttestation,
  issueAttestationWithSecretKeyCleanup,
  issueMultiSignerAttestationWithSecretKeyCleanup,
  cosignAttestationWithSecretKeyCleanup,
  IssuanceError,
} from "./issuer.ts";

// --- Cryptographic + canonicalization helpers --------------------------------
export {
  ed25519Sign,
  ed25519Verify,
  ed25519PublicKey,
  sha256,
  cborEncodeDeterministic,
  cborDecode,
  zeroizeSecretKey,
} from "./primitives.ts";
export { p256IsValidPublicKey, p256Verify } from "./p256.ts";
export type { CborKey, CborValue } from "./cbor.ts";
export { CborDeterministicError } from "./cbor.ts";

// --- Inspection / parsing primitives -----------------------------------------
export {
  CoseSign1ParseError,
  CoseSignParseError,
  EDDSA_ALG,
  ES256_ALG,
  ESP256_ALG,
  LABEL_PREV_HASH,
  LABEL_RECEIPT_KIND,
  LABEL_STREAM_ID,
  SIG_STRUCTURE_CONTEXT_MULTI,
  buildCoseSign,
  buildCoseSign1,
  buildMultiSignerSigStructure,
  buildProtectedHeadersBytes,
  buildSigStructure,
  buildSignerProtectedHeadersBytes,
  parseCoseSign,
  parseCoseSign1,
  parseProtectedHeaders,
  parseSignerProtectedHeaders,
} from "./cose.ts";
export type {
  CoseSignatureBlock,
  MultiSignerAttestationEnvelope,
  ProtectedHeaders,
  SignerProtectedHeaders,
} from "./cose.ts";

// --- Replay tracker + receipt hashes -----------------------------------------
export {
  capturedReplayAttempt,
  createInMemoryReplayTracker,
  serializeReplayScope,
} from "./replay-tracker.ts";
// The function type capturedReplayAttempt returns (= ReplayTracker["recordReplayAttempt"]); EXPERIMENTAL, as that function.
export type { RecordReplayAttempt } from "./replay-tracker-seal.ts";
export {
  receiptContentHash,
  receiptEnvelopeHash,
} from "./receipt-hashes.ts";
export type { ChainCommitmentOverrides } from "./receipt-hashes.ts";

// --- Chain verifier (sequence mode) ------------------------------------------
export { verifyAttestationSequence } from "./chain-verifier.ts";
export type {
  SequenceVerificationOptions,
  SequenceVerificationResult,
} from "./chain-verifier.ts";

// --- Multi-signer verifier ---------------------------------------------------
export { verifyMultiSignerReceipt } from "./multi-signer-verifier.ts";

// --- Replay-adjudication primitives ------------------------------------------
export type {
  AdjudicationTranscript,
  OperationalReplayVerdict,
  ReplayAdjudicationEnvelope,
  ReplayClassification,
  ReplayFailureCode,
} from "./adjudication-contracts.ts";
export {
  REPLAY_ADJUDICATION_STATES,
  REPLAY_FAILURE_CODES,
  buildReplayAdjudicationEnvelope,
  buildReplayKey,
} from "./replay-adjudication.ts";
// API manifest 4bf5cd8: adjudicateReplayAttempt, assertReplayDeterminism and resolveReplayAuthority are REMOVE-listed and are
// no longer public exports. They stay in ./replay-adjudication.ts for core's own callers and tests.
// AdjudicateReplayAttemptInput is REMOVE-listed (API manifest 4bf5cd8), as is its function; it stays in ./replay-adjudication.ts.
export type {
  ReplayAdjudicationResult,
  ReplayAdjudicationState,
} from "./replay-adjudication.ts";
