// SPDX-License-Identifier: Apache-2.0
// Issuance runtime.
// Forward-only. No retroactive signing path.

import {
  buildCoseSign,
  buildCoseSign1,
  buildMultiSignerSigStructure,
  buildProtectedHeadersBytes,
  buildSigStructure,
  buildSignerProtectedHeadersBytes,
  CoseSignParseError,
  EDDSA_ALG,
  ES256_ALG,
  IssuanceError,
  isEcdsaP256Alg,
  parseCoseSign,
  parseProtectedHeaders,
  parseSignerProtectedHeaders,
} from "./cose.ts";
import type { CoseSignatureBlock, ProtectedHeaders } from "./cose.ts";
import { p256IsValidPublicKey, p256Verify } from "./p256.ts";
import { ed25519Sign, zeroizeSecretKey } from "./primitives.ts";
import type {
  CosignerInput,
  Es256IssuanceInput,
  IssuanceInput,
  LegacyEs256IssuanceInput,
  LegacyIssuanceInput,
  LegacyMixedMultiSignerIssuanceInput,
  LegacyMultiSignerIssuanceInput,
  MixedMultiSignerIssuanceInput,
  MultiSignerIssuanceInput,
  SignerKeyInput,
} from "./types.ts";

import { requireVersion } from "./version-range.ts";

/** A protected-header builder. Public issuance passes the strict cose.ts builder; only ./legacy-issuance.ts passes the permissive one. */
export type HeaderBuilder = (headers: ProtectedHeaders) => Uint8Array;

// IssuanceError is defined in cose.ts (unchanged; rule R8-ROW11-FIX-1, to avoid an import cycle) and re-exported here, so every
// existing import of it from issuer.ts and from the package root is unchanged.
export { IssuanceError };

/**
 * Issue an attestation over a decision payload.
 *
 * Verifier symmetry: the Sig_structure constructed here is byte-identical
 * to the one reconstructed by the external verifier.
 *
 * Forward-only: the caller supplies (timestamp, counter, nonce).
 * Monotonicity is the caller's responsibility — issueAttestation does NOT
 * persist or coordinate state.
 */
export function issueAttestationWith(build: HeaderBuilder, input: LegacyIssuanceInput): Uint8Array {
  if (input.secretKey.length !== 32) {
    throw new IssuanceError(`secretKey must be 32 bytes; got ${String(input.secretKey.length)}`);
  }
  if (input.publicKey.length !== 32) {
    throw new IssuanceError(`publicKey must be 32 bytes; got ${String(input.publicKey.length)}`);
  }
  if (input.nonce.length !== 16) {
    throw new IssuanceError(`nonce must be 16 bytes; got ${String(input.nonce.length)}`);
  }
  if (input.counter < 0n) {
    throw new IssuanceError("counter must be non-negative");
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(input.timestamp)) {
    throw new IssuanceError(`timestamp must be RFC3339 UTC with 'Z' suffix; got '${input.timestamp}'`);
  }
  // GREEN-12 Item 4: the shared validator (before: no upper bound, so 2^53 and above were minted and then refused at parse).
  requireVersion("keyVersion", input.keyVersion, IssuanceError);
  requireVersion("bundleVersion", input.bundleVersion, IssuanceError);

  // Optional streamId / receiptKind are forwarded only when supplied. Callers
  // that omit them produce legacy-shaped protected headers verbatim (byte-
  // identical with the prior issuer output).
  if (input.streamId !== undefined && input.streamId.length === 0) {
    throw new IssuanceError("streamId must be a non-empty text string when supplied");
  }
  if (input.receiptKind !== undefined && input.receiptKind.length === 0) {
    throw new IssuanceError("receiptKind must be a non-empty text string when supplied");
  }
  // Optional prevHash. `undefined` → key omitted (legacy / implicit genesis).
  // `null` → explicit genesis marker. Concrete bytes → 32-byte predecessor link.
  if (input.prevHash !== undefined && input.prevHash !== null && input.prevHash.length !== 32) {
    throw new IssuanceError(
      `prevHash must be 32 bytes when supplied as a byte string; got ${String(input.prevHash.length)}`,
    );
  }
  const protectedBytes = build({
    alg: EDDSA_ALG,
    issuerId: input.issuerId,
    keyVersion: input.keyVersion,
    nonce: input.nonce,
    counter: input.counter,
    timestamp: input.timestamp,
    bundleVersion: input.bundleVersion,
    streamId: input.streamId,
    receiptKind: input.receiptKind,
    prevHash: input.prevHash,
  });

  const sigStructure = buildSigStructure(protectedBytes, input.payload);
  const signature = ed25519Sign(sigStructure, input.secretKey);
  return buildCoseSign1(protectedBytes, input.payload, signature, input.emitTag18 === true ? { emitTag18: true } : undefined);
}

/**
 * Issue a single-signer ECDSA P-256 attestation (COSE_Sign1, alg ES256 -7 by default, or ESP256 -9).
 *
 * Same protected-header schema, Sig_structure and envelope as `issueAttestation`; only the algorithm
 * identifier and the signature differ. The signature comes from the caller-supplied `sign` callback and
 * is checked against `publicKey` before the envelope is returned, so a wrong key, a wrong curve, a
 * malformed signature or a signer that hashes differently fails here and not at the verifier.
 */
export function issueEs256AttestationWith(build: HeaderBuilder, input: LegacyEs256IssuanceInput): Uint8Array {
  const alg = input.alg ?? ES256_ALG;
  if (!isEcdsaP256Alg(alg)) {
    throw new IssuanceError(`alg must be ES256 (-7) or ESP256 (-9); got ${String(alg)}`);
  }
  if (!p256IsValidPublicKey(input.publicKey)) {
    throw new IssuanceError("publicKey must be a 65-byte uncompressed P-256 point (0x04 || X || Y) on the curve");
  }
  if (input.nonce.length !== 16) {
    throw new IssuanceError(`nonce must be 16 bytes; got ${String(input.nonce.length)}`);
  }
  if (input.counter < 0n) {
    throw new IssuanceError("counter must be non-negative");
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(input.timestamp)) {
    throw new IssuanceError(`timestamp must be RFC3339 UTC with 'Z' suffix; got '${input.timestamp}'`);
  }
  // GREEN-12 Item 4: the shared validator (before: no upper bound, so 2^53 and above were minted and then refused at parse).
  requireVersion("keyVersion", input.keyVersion, IssuanceError);
  requireVersion("bundleVersion", input.bundleVersion, IssuanceError);
  if (input.streamId !== undefined && input.streamId.length === 0) {
    throw new IssuanceError("streamId must be a non-empty text string when supplied");
  }
  if (input.receiptKind !== undefined && input.receiptKind.length === 0) {
    throw new IssuanceError("receiptKind must be a non-empty text string when supplied");
  }
  if (input.prevHash !== undefined && input.prevHash !== null && input.prevHash.length !== 32) {
    throw new IssuanceError(
      `prevHash must be 32 bytes when supplied as a byte string; got ${String(input.prevHash.length)}`,
    );
  }
  const protectedBytes = build({
    alg,
    issuerId: input.issuerId,
    keyVersion: input.keyVersion,
    nonce: input.nonce,
    counter: input.counter,
    timestamp: input.timestamp,
    bundleVersion: input.bundleVersion,
    streamId: input.streamId,
    receiptKind: input.receiptKind,
    prevHash: input.prevHash,
  });
  const sigStructure = buildSigStructure(protectedBytes, input.payload);
  const signature = input.sign(sigStructure);
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    throw new IssuanceError("sign() must return a 64-byte raw r||s signature");
  }
  if (!p256Verify(sigStructure, signature, input.publicKey)) {
    throw new IssuanceError("signature returned by sign() does not verify under publicKey; no receipt issued");
  }
  return buildCoseSign1(protectedBytes, input.payload, signature, input.emitTag18 === true ? { emitTag18: true } : undefined);
}

function validateSignerKeyMaterial(
  signer: CosignerInput | MultiSignerIssuanceInput,
  label: string,
): void {
  if (signer.secretKey.length !== 32) {
    throw new IssuanceError(`${label} secretKey must be 32 bytes; got ${String(signer.secretKey.length)}`);
  }
  if (signer.publicKey.length !== 32) {
    throw new IssuanceError(`${label} publicKey must be 32 bytes; got ${String(signer.publicKey.length)}`);
  }
  if (signer.issuerId.length === 0) {
    throw new IssuanceError(`${label} issuerId must be a non-empty text string`);
  }
  requireVersion(`${label} keyVersion`, signer.keyVersion, IssuanceError); // GREEN-12 Item 4: the shared validator
}

/**
 * Issue a multi-signer attestation (COSE_Sign per RFC 9052 §4.1).
 *
 * The body issuer is named by the inherited issuance fields and is signed
 * automatically as the first entry in the `signatures` array. Additional
 * cosigners (if any) produce further signature blocks; the minimum signer
 * count is one (body issuer only).
 *
 * Each signer's signature is over the canonical multi-signer Sig_structure
 * (context "Signature") computed over body_protected + the signer's own
 * sign_protected + empty external_aad + payload.
 *
 * A multi-signer envelope with exactly one signer = body issuer is
 * semantically equivalent to a COSE_Sign1 envelope but is byte-distinct.
 */
export function issueMultiSignerAttestationWith(build: HeaderBuilder, input: LegacyMultiSignerIssuanceInput): Uint8Array {
  // emitTag18 exists on IssuanceInput only (COSE_Sign1). A JavaScript caller that passes it here must not have it silently ignored.
  if ((input as unknown as { readonly emitTag18?: unknown }).emitTag18 === true) {
    throw new IssuanceError("emitTag18 applies to COSE_Sign1 receipts only; multi-signer receipts (COSE_Sign) have no tag-18 form here");
  }
  validateSignerKeyMaterial(input, "body issuer");
  if (input.nonce.length !== 16) {
    throw new IssuanceError(`nonce must be 16 bytes; got ${String(input.nonce.length)}`);
  }
  if (input.counter < 0n) {
    throw new IssuanceError("counter must be non-negative");
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(input.timestamp)) {
    throw new IssuanceError(`timestamp must be RFC3339 UTC with 'Z' suffix; got '${input.timestamp}'`);
  }
  requireVersion("bundleVersion", input.bundleVersion, IssuanceError); // GREEN-12 Item 4: the shared validator
  if (input.streamId !== undefined && input.streamId.length === 0) {
    throw new IssuanceError("streamId must be a non-empty text string when supplied");
  }
  if (input.receiptKind !== undefined && input.receiptKind.length === 0) {
    throw new IssuanceError("receiptKind must be a non-empty text string when supplied");
  }
  if (input.prevHash !== undefined && input.prevHash !== null && input.prevHash.length !== 32) {
    throw new IssuanceError(
      `prevHash must be 32 bytes when supplied as a byte string; got ${String(input.prevHash.length)}`,
    );
  }

  // Reject duplicate (issuerId, keyVersion) tuples in the signer list. The
  // body issuer plus any cosigners must form a SET of distinct signer keys.
  const seen = new Set<string>();
  const bodyKey = `${input.issuerId}:${String(input.keyVersion)}`;
  seen.add(bodyKey);
  const cosigners = input.cosigners ?? [];
  for (let i = 0; i < cosigners.length; i++) {
    const c = cosigners[i] as CosignerInput;
    validateSignerKeyMaterial(c, `cosigner[${String(i)}]`);
    const k = `${c.issuerId}:${String(c.keyVersion)}`;
    if (seen.has(k)) {
      throw new IssuanceError(`duplicate signer key id: ${k}`);
    }
    seen.add(k);
  }

  const bodyProtectedBytes = build({
    alg: EDDSA_ALG,
    issuerId: input.issuerId,
    keyVersion: input.keyVersion,
    nonce: input.nonce,
    counter: input.counter,
    timestamp: input.timestamp,
    bundleVersion: input.bundleVersion,
    streamId: input.streamId,
    receiptKind: input.receiptKind,
    prevHash: input.prevHash,
  });

  const sigBlocks: Array<CoseSignatureBlock> = [];
  // Body issuer signs first.
  {
    const signProtectedBytes = buildSignerProtectedHeadersBytes({
      alg: EDDSA_ALG,
      issuerId: input.issuerId,
      keyVersion: input.keyVersion,
    });
    const sigStructure = buildMultiSignerSigStructure(
      bodyProtectedBytes,
      signProtectedBytes,
      input.payload,
    );
    const signature = ed25519Sign(sigStructure, input.secretKey);
    sigBlocks.push({
      signProtectedHeaders: signProtectedBytes,
      signUnprotectedHeaders: new Map<number | string, unknown>(),
      signature,
    });
  }
  // Cosigners sign next.
  for (let i = 0; i < cosigners.length; i++) {
    const c = cosigners[i] as CosignerInput;
    const signProtectedBytes = buildSignerProtectedHeadersBytes({
      alg: EDDSA_ALG,
      issuerId: c.issuerId,
      keyVersion: c.keyVersion,
    });
    const sigStructure = buildMultiSignerSigStructure(
      bodyProtectedBytes,
      signProtectedBytes,
      input.payload,
    );
    const signature = ed25519Sign(sigStructure, c.secretKey);
    sigBlocks.push({
      signProtectedHeaders: signProtectedBytes,
      signUnprotectedHeaders: new Map<number | string, unknown>(),
      signature,
    });
  }

  return buildCoseSign(bodyProtectedBytes, input.payload, sigBlocks);
}

/**
 * Append a cosigner signature to an existing COSE_Sign envelope.
 *
 * The envelope's body_protected and payload are NOT modified; the new
 * signer's signature is computed over the canonical multi-signer
 * Sig_structure (context "Signature") and appended to the signatures array.
 *
 * The cosigner does NOT need any other signer's secret key. The function
 * preserves all existing signature blocks byte-identically.
 *
 * Cosigning a COSE_Sign1 envelope is NOT supported by this function — the
 * original signer's signature is over a DIFFERENT Sig_structure (context
 * "Signature1") and cannot be transplanted. Mint COSE_Sign from the start
 * via `issueMultiSignerAttestation` if cosigning is anticipated.
 */
export function cosignAttestationUnchecked(
  envelopeBytes: Uint8Array,
  cosigner: CosignerInput,
): Uint8Array {
  validateSignerKeyMaterial(cosigner, "cosigner");
  let envelope: ReturnType<typeof parseCoseSign>;
  try {
    envelope = parseCoseSign(envelopeBytes);
  } catch (err) {
    if (err instanceof CoseSignParseError) {
      throw new IssuanceError(`cosign target is not a COSE_Sign envelope: ${err.message}`);
    }
    throw err;
  }

  // Reject duplicate signer keys.
  const seen = new Set<string>();
  for (const sig of envelope.signatures) {
    const sp = parseSignerProtectedHeaders(sig.signProtectedHeaders);
    seen.add(`${sp.issuerId}:${String(sp.keyVersion)}`);
  }
  const newKey = `${cosigner.issuerId}:${String(cosigner.keyVersion)}`;
  if (seen.has(newKey)) {
    throw new IssuanceError(`signer ${newKey} already present in envelope; cosign would duplicate`);
  }

  // Sanity-check that the existing body parses (defensive; parseCoseSign
  // returned successfully so this should not throw).
  parseProtectedHeaders(envelope.bodyProtectedHeaders);

  const signProtectedBytes = buildSignerProtectedHeadersBytes({
    alg: EDDSA_ALG,
    issuerId: cosigner.issuerId,
    keyVersion: cosigner.keyVersion,
  });
  const sigStructure = buildMultiSignerSigStructure(
    envelope.bodyProtectedHeaders,
    signProtectedBytes,
    envelope.payload,
  );
  const signature = ed25519Sign(sigStructure, cosigner.secretKey);
  const newBlock: CoseSignatureBlock = {
    signProtectedHeaders: signProtectedBytes,
    signUnprotectedHeaders: new Map<number | string, unknown>(),
    signature,
  };
  const allSignatures = [...envelope.signatures, newBlock];
  return buildCoseSign(envelope.bodyProtectedHeaders, envelope.payload, allSignatures);
}

// -----------------------------------------------------------------------------
// Mixed-algorithm multi-signer issuance (Ed25519 and ECDSA P-256 signers in one COSE_Sign).
// -----------------------------------------------------------------------------

/** Checks one mixed-algorithm signer and returns the COSE algorithm identifier its signature block will carry. */
function validateMixedSigner(s: SignerKeyInput, label: string): number {
  if (typeof s.issuerId !== "string" || s.issuerId.length === 0) {
    throw new IssuanceError(`${label} issuerId must be a non-empty text string`);
  }
  requireVersion(`${label} keyVersion`, s.keyVersion, IssuanceError); // GREEN-12 Item 4: the shared validator
  if (s.kind === "ed25519") {
    if (s.secretKey.length !== 32) {
      throw new IssuanceError(`${label} secretKey must be 32 bytes; got ${String(s.secretKey.length)}`);
    }
    if (s.publicKey.length !== 32) {
      throw new IssuanceError(`${label} publicKey must be 32 bytes; got ${String(s.publicKey.length)}`);
    }
    return EDDSA_ALG;
  }
  if (s.kind === "p256") {
    const alg = s.alg ?? ES256_ALG;
    if (!isEcdsaP256Alg(alg)) {
      throw new IssuanceError(`${label} alg must be ES256 (-7) or ESP256 (-9); got ${String(alg)}`);
    }
    if (!p256IsValidPublicKey(s.publicKey)) {
      throw new IssuanceError(`${label} publicKey must be a 65-byte uncompressed P-256 point (0x04 || X || Y) on the curve`);
    }
    if (typeof s.sign !== "function") {
      throw new IssuanceError(`${label} sign must be a function`);
    }
    return alg;
  }
  throw new IssuanceError(`${label} kind must be "ed25519" or "p256"`);
}

function signMixed(s: SignerKeyInput, sigStructure: Uint8Array, label: string): Uint8Array {
  if (s.kind === "ed25519") return ed25519Sign(sigStructure, s.secretKey);
  const signature = s.sign(sigStructure);
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    throw new IssuanceError(`${label} sign() must return a 64-byte raw r||s signature`);
  }
  if (!p256Verify(sigStructure, signature, s.publicKey)) {
    throw new IssuanceError(`${label} signature returned by sign() does not verify under its publicKey; no receipt issued`);
  }
  return signature;
}

/**
 * Issue a multi-signer attestation (COSE_Sign) in which each signer may use Ed25519 or ECDSA P-256 (ES256 / ESP256).
 *
 * Same envelope, body header schema and per-signer Sig_structure as `issueMultiSignerAttestation`; only the
 * per-signer algorithm and signature differ. The body protected header carries the body issuer's algorithm, which
 * the verifier requires to equal that issuer's own signature block. With only Ed25519 signers the output is
 * byte-identical to `issueMultiSignerAttestation`. A P-256 signature that does not verify under its stated public
 * key is refused here, before any envelope exists.
 */
export function issueMixedMultiSignerAttestationWith(build: HeaderBuilder, input: LegacyMixedMultiSignerIssuanceInput): Uint8Array {
  const bodyAlg = validateMixedSigner(input.signer, "body issuer");
  if (input.nonce.length !== 16) {
    throw new IssuanceError(`nonce must be 16 bytes; got ${String(input.nonce.length)}`);
  }
  if (input.counter < 0n) {
    throw new IssuanceError("counter must be non-negative");
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(input.timestamp)) {
    throw new IssuanceError(`timestamp must be RFC3339 UTC with 'Z' suffix; got '${input.timestamp}'`);
  }
  requireVersion("bundleVersion", input.bundleVersion, IssuanceError); // GREEN-12 Item 4: the shared validator
  if (input.streamId !== undefined && input.streamId.length === 0) {
    throw new IssuanceError("streamId must be a non-empty text string when supplied");
  }
  if (input.receiptKind !== undefined && input.receiptKind.length === 0) {
    throw new IssuanceError("receiptKind must be a non-empty text string when supplied");
  }
  if (input.prevHash !== undefined && input.prevHash !== null && input.prevHash.length !== 32) {
    throw new IssuanceError(
      `prevHash must be 32 bytes when supplied as a byte string; got ${String(input.prevHash.length)}`,
    );
  }
  const seen = new Set<string>([`${input.signer.issuerId}:${String(input.signer.keyVersion)}`]);
  const cosigners = input.cosigners ?? [];
  const cosignerAlgs: Array<number> = [];
  for (let i = 0; i < cosigners.length; i++) {
    const c = cosigners[i] as SignerKeyInput;
    cosignerAlgs.push(validateMixedSigner(c, `cosigner[${String(i)}]`));
    const k = `${c.issuerId}:${String(c.keyVersion)}`;
    if (seen.has(k)) {
      throw new IssuanceError(`duplicate signer key id: ${k}`);
    }
    seen.add(k);
  }

  const bodyProtectedBytes = build({
    alg: bodyAlg,
    issuerId: input.signer.issuerId,
    keyVersion: input.signer.keyVersion,
    nonce: input.nonce,
    counter: input.counter,
    timestamp: input.timestamp,
    bundleVersion: input.bundleVersion,
    streamId: input.streamId,
    receiptKind: input.receiptKind,
    prevHash: input.prevHash,
  });

  const all: ReadonlyArray<{ readonly s: SignerKeyInput; readonly alg: number; readonly label: string }> = [
    { s: input.signer, alg: bodyAlg, label: "body issuer" },
    ...cosigners.map((c, i) => ({ s: c, alg: cosignerAlgs[i] as number, label: `cosigner[${String(i)}]` })),
  ];
  const sigBlocks: Array<CoseSignatureBlock> = [];
  for (const { s, alg, label } of all) {
    const signProtectedBytes = buildSignerProtectedHeadersBytes({ alg, issuerId: s.issuerId, keyVersion: s.keyVersion });
    const sigStructure = buildMultiSignerSigStructure(bodyProtectedBytes, signProtectedBytes, input.payload);
    sigBlocks.push({
      signProtectedHeaders: signProtectedBytes,
      signUnprotectedHeaders: new Map<number | string, unknown>(),
      signature: signMixed(s, sigStructure, label),
    });
  }
  return buildCoseSign(bodyProtectedBytes, input.payload, sigBlocks);
}

/**
 * Append a cosigner signature (Ed25519 or ECDSA P-256) to an existing COSE_Sign envelope.
 * Counterpart of `cosignAttestation` for mixed-algorithm receipts: the body protected headers, the payload and
 * every existing signature block are preserved byte for byte, and a duplicate signer key id is refused.
 */
export function cosignMixedAttestationUnchecked(envelopeBytes: Uint8Array, cosigner: SignerKeyInput): Uint8Array {
  const alg = validateMixedSigner(cosigner, "cosigner");
  let envelope: ReturnType<typeof parseCoseSign>;
  try {
    envelope = parseCoseSign(envelopeBytes);
  } catch (err) {
    if (err instanceof CoseSignParseError) {
      throw new IssuanceError(`cosign target is not a COSE_Sign envelope: ${err.message}`);
    }
    throw err;
  }
  const seen = new Set<string>();
  for (const sig of envelope.signatures) {
    const sp = parseSignerProtectedHeaders(sig.signProtectedHeaders);
    seen.add(`${sp.issuerId}:${String(sp.keyVersion)}`);
  }
  const newKey = `${cosigner.issuerId}:${String(cosigner.keyVersion)}`;
  if (seen.has(newKey)) {
    throw new IssuanceError(`signer ${newKey} already present in envelope; cosign would duplicate`);
  }
  parseProtectedHeaders(envelope.bodyProtectedHeaders);
  const signProtectedBytes = buildSignerProtectedHeadersBytes({ alg, issuerId: cosigner.issuerId, keyVersion: cosigner.keyVersion });
  const sigStructure = buildMultiSignerSigStructure(envelope.bodyProtectedHeaders, signProtectedBytes, envelope.payload);
  const newBlock: CoseSignatureBlock = {
    signProtectedHeaders: signProtectedBytes,
    signUnprotectedHeaders: new Map<number | string, unknown>(),
    signature: signMixed(cosigner, sigStructure, "cosigner"),
  };
  return buildCoseSign(envelope.bodyProtectedHeaders, envelope.payload, [...envelope.signatures, newBlock]);
}

/**
 * Opt-in zeroizing variant of `issueAttestation`.
 *
 * Performs the same signing operation as `issueAttestation` and additionally
 * overwrites `input.secretKey` with zeros in a finally block — cleanup runs
 * after both successful and failed signing. The buffer instance referenced
 * by `input.secretKey` is preserved (no reallocation).
 *
 * This is a best-effort cleanup of the buffer the caller supplied. It does
 * not guarantee removal of all copies from the JavaScript runtime, garbage
 * collector, host environment, swap, debugger attachments, or any
 * underlying cryptographic provider.
 *
 * Callers that need to retain `input.secretKey` after signing must use
 * `issueAttestation` directly.
 */
export function issueAttestationWithSecretKeyCleanup(input: IssuanceInput): Uint8Array {
  try {
    return issueAttestation(input);
  } finally {
    zeroizeSecretKey(input.secretKey);
  }
}

/**
 * Opt-in zeroizing variant of `issueMultiSignerAttestation`.
 *
 * Performs the same signing operation as `issueMultiSignerAttestation` and
 * additionally overwrites `input.secretKey` and every
 * `input.cosigners[i].secretKey` with zeros in a finally block — cleanup
 * runs after both successful and failed signing. Each buffer instance is
 * preserved (no reallocation).
 *
 * This is a best-effort cleanup of the buffers the caller supplied. It
 * does not guarantee removal of all copies from the JavaScript runtime,
 * garbage collector, host environment, swap, debugger attachments, or any
 * underlying cryptographic provider.
 *
 * Callers that need to retain any of these buffers after signing must use
 * `issueMultiSignerAttestation` directly.
 */
export function issueMultiSignerAttestationWithSecretKeyCleanup(
  input: MultiSignerIssuanceInput,
): Uint8Array {
  try {
    return issueMultiSignerAttestation(input);
  } finally {
    zeroizeSecretKey(input.secretKey);
    const cosigners = input.cosigners ?? [];
    for (let i = 0; i < cosigners.length; i++) {
      const c = cosigners[i] as CosignerInput;
      zeroizeSecretKey(c.secretKey);
    }
  }
}

/**
 * Opt-in zeroizing variant of `cosignAttestation`.
 *
 * Performs the same signing operation as `cosignAttestation` and
 * additionally overwrites `cosigner.secretKey` with zeros in a finally
 * block — cleanup runs after both successful and failed signing. The
 * buffer instance is preserved (no reallocation).
 *
 * This is a best-effort cleanup of the buffer the caller supplied. It
 * does not guarantee removal of all copies from the JavaScript runtime,
 * garbage collector, host environment, swap, debugger attachments, or any
 * underlying cryptographic provider.
 *
 * Callers that need to retain `cosigner.secretKey` after signing must use
 * `cosignAttestation` directly.
 */
export function cosignAttestationWithSecretKeyCleanup(
  envelopeBytes: Uint8Array,
  cosigner: CosignerInput,
): Uint8Array {
  try {
    return cosignAttestation(envelopeBytes, cosigner);
  } finally {
    zeroizeSecretKey(cosigner.secretKey);
  }
}

// ---- S8-28 step 5: PUBLIC issuance requires a stream ID (types and runtime). The implementations above take the header builder;
// the public functions pass the strict builder after this check. The legacy path (stream ID optional) is ./legacy-issuance.ts only.

/** Refuse an absent, empty or whitespace-only stream ID: hard failure, nothing is signed. R-8: the same predicate as the parser's. */
export function requireStreamId(input: { readonly streamId?: unknown }): void {
  if (typeof input.streamId !== "string" || input.streamId.trim().length === 0) {
    throw new IssuanceError("streamId is required on every new receipt (S8-28): it names the sequence this receipt belongs to; there is no default and nothing was signed");
  }
}

/** Cosign keeps the body's stream ID and cannot add one: refuse a body that carries none (a body that does not parse is left to the cosign's own error). */
function requireBodyStreamId(envelopeBytes: Uint8Array): void {
  let streamId: string | undefined;
  try {
    streamId = parseProtectedHeaders(parseCoseSign(envelopeBytes).bodyProtectedHeaders).streamId;
  } catch {
    return;
  }
  if (typeof streamId !== "string" || streamId.trim().length === 0) {
    throw new IssuanceError("the body carries no stream ID: cosign keeps the body's stream ID and cannot add one (S8-28); issue the body with a streamId; nothing was signed");
  }
}

export function issueAttestation(input: IssuanceInput): Uint8Array {
  requireStreamId(input);
  return issueAttestationWith(buildProtectedHeadersBytes, input);
}

export function issueEs256Attestation(input: Es256IssuanceInput): Uint8Array {
  requireStreamId(input);
  return issueEs256AttestationWith(buildProtectedHeadersBytes, input);
}

export function issueMultiSignerAttestation(input: MultiSignerIssuanceInput): Uint8Array {
  requireStreamId(input);
  return issueMultiSignerAttestationWith(buildProtectedHeadersBytes, input);
}

export function issueMixedMultiSignerAttestation(input: MixedMultiSignerIssuanceInput): Uint8Array {
  requireStreamId(input);
  return issueMixedMultiSignerAttestationWith(buildProtectedHeadersBytes, input);
}

export function cosignAttestation(envelopeBytes: Uint8Array, cosigner: CosignerInput): Uint8Array {
  requireBodyStreamId(envelopeBytes);
  return cosignAttestationUnchecked(envelopeBytes, cosigner);
}

export function cosignMixedAttestation(envelopeBytes: Uint8Array, cosigner: SignerKeyInput): Uint8Array {
  requireBodyStreamId(envelopeBytes);
  return cosignMixedAttestationUnchecked(envelopeBytes, cosigner);
}
