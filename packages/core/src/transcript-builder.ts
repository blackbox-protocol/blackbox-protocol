// SPDX-License-Identifier: Apache-2.0
// Deterministic transcript builder.
//
// Constructs a VerificationTranscript from primitive inputs in a fully
// deterministic, replayable manner. No clocks, no randomness, no mutable
// state. Identical inputs → byte-identical transcript and transcriptHash.
//
// transcriptHash is SHA-256 of the canonical Deterministic-CBOR encoding
// of the transcript with the `transcriptHash` field excluded.

import type { CborKey, CborValue } from "./cbor.ts";
import { cborEncodeDeterministic, sha256 } from "./primitives.ts";
import type { VerificationTranscript } from "./transcript.ts";
import type { AxisError, AxisVerdicts, VerificationResult } from "./types.ts";

const HEX_LOOKUP = "0123456789abcdef";

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    if (byte === undefined) {
      throw new Error("Unexpected undefined byte during hex encoding");
    }
    out += HEX_LOOKUP[(byte >> 4) & 0x0f];
    out += HEX_LOOKUP[byte & 0x0f];
  }
  return out;
}

// Stable axis-order: cryptographic → semantic → authorization → temporal →
// revocation → replay → chain. Identical to the verifier execution order;
// per-axis errors are emitted in this order by verifyAttestation.
const AXIS_ORDER = [
  "cryptographic",
  "semantic",
  "authorization",
  "temporal",
  "revocation",
  "replay",
  "chain",
] as const satisfies ReadonlyArray<keyof AxisVerdicts>;

function orderFailureCodes(errors: ReadonlyArray<AxisError>): ReadonlyArray<string> {
  // Bucket errors by axis (preserving in-bucket insertion order), then
  // emit per-axis lists in canonical axis order. Insertion order is the
  // verifier's deterministic evaluation order; we do NOT alphabetize within
  // a bucket to preserve the verifier's evidentiary sequence.
  const byAxis = new Map<keyof AxisVerdicts, Array<string>>();
  for (const axis of AXIS_ORDER) byAxis.set(axis, []);
  for (const err of errors) {
    const bucket = byAxis.get(err.axis);
    if (bucket === undefined) {
      throw new Error(`Unknown axis '${String(err.axis)}' in verifier error stream`);
    }
    bucket.push(err.code);
  }
  const out: Array<string> = [];
  for (const axis of AXIS_ORDER) {
    const bucket = byAxis.get(axis);
    if (bucket === undefined) continue;
    for (const code of bucket) out.push(code);
  }
  return out;
}

function canonicalAxes(axes: AxisVerdicts): AxisVerdicts {
  // Rebuild a new AxisVerdicts with fields in canonical declaration order.
  // The interface itself is already canonical; rebuild protects against
  // caller-supplied objects with arbitrary key order.
  return {
    cryptographic: axes.cryptographic,
    semantic: axes.semantic,
    authorization: axes.authorization,
    temporal: axes.temporal,
    revocation: axes.revocation,
    replay: axes.replay,
    chain: axes.chain,
  };
}

function transcriptWithoutHashAsMap(t: VerificationTranscript): ReadonlyMap<CborKey, CborValue> {
  // Encode the transcript as a CBOR map with explicit field ordering. The
  // local deterministic-CBOR encoder will further canonicalize key ordering
  // (length-then-bytewise); setting fields here in declaration order is for
  // readability, not correctness.
  const m = new Map<CborKey, CborValue>();
  m.set("transcriptVersion", t.transcriptVersion);
  m.set("attestationHash", t.attestationHash);
  m.set("trustAnchorVersion", t.trustAnchorVersion);
  m.set("issuerId", t.issuerId);
  m.set("keyVersion", t.keyVersion);
  m.set("composite", t.composite);
  const axesMap = new Map<CborKey, CborValue>();
  axesMap.set("cryptographic", t.axes.cryptographic);
  axesMap.set("semantic", t.axes.semantic);
  axesMap.set("authorization", t.axes.authorization);
  axesMap.set("temporal", t.axes.temporal);
  axesMap.set("revocation", t.axes.revocation);
  // Replay and chain axis values are `boolean | "not_evaluated"`; both shapes
  // round-trip through deterministic CBOR.
  axesMap.set("replay", t.axes.replay);
  axesMap.set("chain", t.axes.chain);
  m.set("axes", axesMap);
  const failureArr: ReadonlyArray<CborValue> = t.failureCodes.map((c) => c);
  m.set("failureCodes", failureArr);
  // transcriptHash is intentionally excluded.
  return m;
}

export function serializeTranscriptDeterministically(t: VerificationTranscript): Uint8Array {
  // Returns the canonical Deterministic-CBOR encoding INCLUDING the
  // transcriptHash field. Callers comparing two transcripts for byte equality
  // use this; callers computing the transcriptHash use the without-hash form
  // internally.
  const m = transcriptWithoutHashAsMap(t);
  const withHash = new Map<CborKey, CborValue>(m);
  withHash.set("transcriptHash", t.transcriptHash);
  return cborEncodeDeterministic(withHash);
}

export interface BuildVerificationTranscriptInput {
  readonly attestationBytes: Uint8Array;
  readonly trustAnchorVersion: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  readonly verificationResult: VerificationResult;
}

export function buildVerificationTranscript(
  input: BuildVerificationTranscriptInput,
): VerificationTranscript {
  // GREEN-11 Item 1 (G10-C): every input field is read exactly once, so the hashed transcript and the returned transcript
  // cannot differ (a getter could otherwise answer differently for the hash and for the returned object).
  const { attestationBytes, trustAnchorVersion, issuerId, keyVersion, verificationResult } = input;
  const attestationHash = bytesToHex(sha256(attestationBytes));
  const axes = canonicalAxes(verificationResult.axes);
  const failureCodes = orderFailureCodes(verificationResult.perAxisErrors);
  const composite = verificationResult.composite;

  // Compose the without-hash transcript, encode it, hash it.
  const pendingMap = transcriptWithoutHashAsMap({
    transcriptVersion: 1,
    attestationHash,
    trustAnchorVersion,
    issuerId,
    keyVersion,
    axes,
    composite,
    failureCodes,
    transcriptHash: "",
  });
  const encoded = cborEncodeDeterministic(pendingMap);
  const transcriptHash = bytesToHex(sha256(encoded));

  return {
    transcriptVersion: 1,
    attestationHash,
    trustAnchorVersion,
    issuerId,
    keyVersion,
    axes,
    composite,
    failureCodes,
    transcriptHash,
  };
}
