// SPDX-License-Identifier: Apache-2.0
// Raw CBOR receipt fixtures for cddl-schema.test.ts (SCHEMA.cddl against the pinned CDDL validator).
//
// Representation: raw binary .cbor files, one receipt per file. No hex, Base64 or JSON wrapping.
//
// Valid fixtures are produced by the current issuer from fixed inputs and fixed byte-pattern test keys
// (the same kind of test-only keys the other core tests use; no operational key is involved).
// Ed25519 signatures are deterministic, so those fixtures can be rebuilt byte for byte. ECDSA P-256
// signatures are not deterministic, so when rebuilding, the stored signature is handed back to the
// issuer through its own sign callback; the issuer checks it against the public key over the freshly
// built Sig_structure and refuses it if anything signed has changed.
//
// Invalid fixtures are each exactly one named defect applied to one valid fixture.
//
// Regenerate (overwrites packages/core/tests/fixtures/cddl/*.cbor):
//   cd packages/core && npx tsx tests/cddl-fixtures.ts --write

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ESP256_ALG,
  cborDecode,
  cborEncodeDeterministic,
  ed25519PublicKey,
} from "../src/index.ts";
import type { CborKey, CborValue } from "../src/index.ts";
import { es256KeyPairFromPrivateScalar } from "../src/es256-node.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation, issueEs256Attestation, issueMixedMultiSignerAttestation, issueMultiSignerAttestation } from "../src/legacy-issuance.ts";

export const FIXTURE_DIR_REL = "packages/core/tests/fixtures/cddl";
export const FIXTURE_DIR = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "cddl");

const pattern = (length: number, start: number): Uint8Array => {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = (start + i) & 0xff;
  return out;
};

// Test-only key material (byte patterns), never used outside tests.
const ED_BODY_SK = pattern(32, 1);
const ED_CO_SK = pattern(32, 71);
const P256_SCALAR = pattern(32, 101);

const NONCE = pattern(16, 0x40);
const PREV_HASH = pattern(32, 0xa0);
const TIMESTAMP = "2026-06-01T00:00:00Z";
const PAYLOAD = new Uint8Array([1, 2, 3, 4]);

const ED_BODY_PK = ed25519PublicKey(ED_BODY_SK);
const ED_CO_PK = ed25519PublicKey(ED_CO_SK);

/** Stored fixture bytes by name, used to hand stored P-256 signatures back to the issuer. */
export type StoredFixtures = ReadonlyMap<string, Uint8Array>;

/** Signature of a COSE_Sign1 envelope (element 3), or of signature block `block` of a COSE_Sign envelope. */
function storedSignature(bytes: Uint8Array, block: number | null): Uint8Array {
  const env = cborDecode(bytes) as ReadonlyArray<CborValue>;
  if (block === null) return env[3] as Uint8Array;
  const blocks = env[3] as ReadonlyArray<ReadonlyArray<CborValue>>;
  return (blocks[block] as ReadonlyArray<CborValue>)[2] as Uint8Array;
}

function p256Sign(name: string, block: number | null, stored: StoredFixtures | undefined): (m: Uint8Array) => Uint8Array {
  const kp = es256KeyPairFromPrivateScalar(P256_SCALAR);
  if (stored === undefined) return kp.sign;
  const bytes = stored.get(name);
  if (bytes === undefined) throw new Error(`stored fixture missing: ${name}`);
  const sig = storedSignature(bytes, block);
  return () => sig;
}

const P256_PK = es256KeyPairFromPrivateScalar(P256_SCALAR).publicKey;

const base = {
  keyVersion: 0,
  nonce: NONCE,
  timestamp: TIMESTAMP,
  bundleVersion: 0,
  payload: PAYLOAD,
} as const;

const edBody = { issuerId: "cddl-fixture", secretKey: ED_BODY_SK, publicKey: ED_BODY_PK } as const;

/** Every receipt shape the issuer emits that SCHEMA.cddl's `receipt` rule is meant to accept. */
export function buildValidFixtures(stored?: StoredFixtures): Map<string, Uint8Array> {
  const v = new Map<string, Uint8Array>();
  v.set("v01-sign1-minimal", issueAttestation({ ...base, ...edBody, counter: 0n }));
  v.set("v02-sign1-stream-id-receipt-kind", issueAttestation({ ...base, ...edBody, counter: 1n, streamId: "cddl-stream", receiptKind: "decision" }));
  v.set("v03-sign1-prev-hash-bytes", issueAttestation({ ...base, ...edBody, counter: 2n, streamId: "cddl-stream", prevHash: PREV_HASH }));
  v.set("v04-sign1-prev-hash-null", issueAttestation({ ...base, ...edBody, counter: 3n, streamId: "cddl-stream", prevHash: null }));
  v.set("v05-sign1-tag18", issueAttestation({ ...base, ...edBody, counter: 4n, emitTag18: true }));
  v.set("v06-sign1-es256", issueEs256Attestation({
    ...base, issuerId: "cddl-fixture-p256", publicKey: P256_PK, counter: 0n, sign: p256Sign("v06-sign1-es256", null, stored),
  }));
  v.set("v07-sign1-esp256", issueEs256Attestation({
    ...base, issuerId: "cddl-fixture-p256", publicKey: P256_PK, counter: 1n, alg: ESP256_ALG, sign: p256Sign("v07-sign1-esp256", null, stored),
  }));
  v.set("v08-sign-one-signer", issueMultiSignerAttestation({ ...base, ...edBody, counter: 10n }));
  v.set("v09-sign-two-signers", issueMultiSignerAttestation({
    ...base, ...edBody, counter: 11n,
    cosigners: [{ issuerId: "cddl-fixture-co", keyVersion: 0, secretKey: ED_CO_SK, publicKey: ED_CO_PK }],
  }));
  v.set("v10-sign-chain-fields", issueMultiSignerAttestation({
    ...base, ...edBody, counter: 12n, streamId: "cddl-stream", receiptKind: "decision", prevHash: PREV_HASH,
    cosigners: [{ issuerId: "cddl-fixture-co", keyVersion: 0, secretKey: ED_CO_SK, publicKey: ED_CO_PK }],
  }));
  v.set("v11-sign-mixed-ed25519-body-es256-cosigner", issueMixedMultiSignerAttestation({
    ...base, counter: 13n,
    signer: { kind: "ed25519", issuerId: "cddl-fixture", keyVersion: 0, secretKey: ED_BODY_SK, publicKey: ED_BODY_PK },
    cosigners: [{ kind: "p256", issuerId: "cddl-fixture-p256", keyVersion: 0, publicKey: P256_PK, sign: p256Sign("v11-sign-mixed-ed25519-body-es256-cosigner", 1, stored) }],
  }));
  v.set("v12-sign-mixed-esp256-body-ed25519-cosigner", issueMixedMultiSignerAttestation({
    ...base, counter: 14n,
    signer: { kind: "p256", issuerId: "cddl-fixture-p256", keyVersion: 0, publicKey: P256_PK, alg: ESP256_ALG, sign: p256Sign("v12-sign-mixed-esp256-body-ed25519-cosigner", 0, stored) },
    cosigners: [{ kind: "ed25519", issuerId: "cddl-fixture", keyVersion: 0, secretKey: ED_BODY_SK, publicKey: ED_BODY_PK }],
  }));
  return v;
}

// ---- one-defect mutations ----------------------------------------------------------------------

type Env = Array<CborValue>;
const envOf = (b: Uint8Array): Env => [...(cborDecode(b) as ReadonlyArray<CborValue>)];
const mapOf = (b: CborValue): Map<CborKey, CborValue> => new Map(cborDecode(b as Uint8Array) as ReadonlyMap<CborKey, CborValue>);
const enc = (v: CborValue): Uint8Array => cborEncodeDeterministic(v);

function withBodyHeader(b: Uint8Array, edit: (m: Map<CborKey, CborValue>) => void): Uint8Array {
  const env = envOf(b);
  const m = mapOf(env[0] as CborValue);
  edit(m);
  env[0] = enc(m);
  return enc(env);
}

function withSignerBlock(b: Uint8Array, index: number, edit: (blk: Array<CborValue>) => Array<CborValue>): Uint8Array {
  const env = envOf(b);
  const blocks = [...(env[3] as ReadonlyArray<ReadonlyArray<CborValue>>)].map((x) => [...x]);
  blocks[index] = edit(blocks[index] as Array<CborValue>);
  env[3] = blocks;
  return enc(env);
}

export interface InvalidFixture {
  readonly name: string;
  readonly base: string;
  readonly defect: string;
  readonly build: (valid: ReadonlyMap<string, Uint8Array>) => Uint8Array;
}

const get = (valid: ReadonlyMap<string, Uint8Array>, name: string): Uint8Array => {
  const b = valid.get(name);
  if (b === undefined) throw new Error(`valid fixture missing: ${name}`);
  return b;
};

/** Each entry: one named defect applied to one valid fixture. SCHEMA.cddl must reject every one. */
export const INVALID_FIXTURES: ReadonlyArray<InvalidFixture> = [
  { name: "x01-truncated", base: "v01-sign1-minimal", defect: "last byte removed (incomplete CBOR item)",
    build: (v) => get(v, "v01-sign1-minimal").slice(0, -1) },
  { name: "x02-sign1-three-elements", base: "v01-sign1-minimal", defect: "envelope array has 3 elements (signature dropped)",
    build: (v) => enc(envOf(get(v, "v01-sign1-minimal")).slice(0, 3)) },
  { name: "x03-sign1-signature-63-bytes", base: "v01-sign1-minimal", defect: "signature is 63 bytes, not 64",
    build: (v) => { const e = envOf(get(v, "v01-sign1-minimal")); e[3] = (e[3] as Uint8Array).slice(0, 63); return enc(e); } },
  { name: "x04-sign1-unprotected-not-empty", base: "v01-sign1-minimal", defect: "unprotected header map has one entry",
    build: (v) => { const e = envOf(get(v, "v01-sign1-minimal")); e[1] = new Map<CborKey, CborValue>([[4, new Uint8Array([1])]]); return enc(e); } },
  { name: "x05-sign1-alg-minus-6", base: "v01-sign1-minimal", defect: "body alg is -6 (not -8, -7 or -9)",
    build: (v) => withBodyHeader(get(v, "v01-sign1-minimal"), (m) => { m.set(1, -6); }) },
  { name: "x06-sign1-nonce-8-bytes", base: "v01-sign1-minimal", defect: "nonce is 8 bytes, not 16",
    build: (v) => withBodyHeader(get(v, "v01-sign1-minimal"), (m) => { m.set("nonce", new Uint8Array(8)); }) },
  { name: "x07-sign1-prev-hash-16-bytes", base: "v03-sign1-prev-hash-bytes", defect: "prev_hash is 16 bytes, not 32 or null",
    build: (v) => withBodyHeader(get(v, "v03-sign1-prev-hash-bytes"), (m) => { m.set("prev_hash", new Uint8Array(16)); }) },
  { name: "x08-sign1-issuer-id-missing", base: "v01-sign1-minimal", defect: "required issuer_id key removed",
    build: (v) => withBodyHeader(get(v, "v01-sign1-minimal"), (m) => { m.delete("issuer_id"); }) },
  { name: "x09-sign1-counter-negative", base: "v01-sign1-minimal", defect: "counter is -1 (not uint)",
    build: (v) => withBodyHeader(get(v, "v01-sign1-minimal"), (m) => { m.set("counter", -1); }) },
  { name: "x10-sign1-payload-text", base: "v01-sign1-minimal", defect: "payload is a text string, not a byte string",
    build: (v) => { const e = envOf(get(v, "v01-sign1-minimal")); e[2] = "payload"; return enc(e); } },
  { name: "x11-sign1-protected-not-cbor", base: "v01-sign1-minimal", defect: "protected byte string does not hold a CBOR map",
    build: (v) => { const e = envOf(get(v, "v01-sign1-minimal")); e[0] = new Uint8Array([0xff]); return enc(e); } },
  { name: "x12-sign-no-signatures", base: "v09-sign-two-signers", defect: "signatures array is empty",
    build: (v) => { const e = envOf(get(v, "v09-sign-two-signers")); e[3] = []; return enc(e); } },
  { name: "x13-sign-signer-block-two-elements", base: "v09-sign-two-signers", defect: "a signature block has 2 elements",
    build: (v) => withSignerBlock(get(v, "v09-sign-two-signers"), 1, (blk) => blk.slice(0, 2)) },
  { name: "x14-sign-signer-alg-minus-6", base: "v09-sign-two-signers", defect: "a signer's protected alg is -6",
    build: (v) => withSignerBlock(get(v, "v09-sign-two-signers"), 1, (blk) => {
      const m = mapOf(blk[0] as CborValue); m.set(1, -6); return [enc(m), blk[1] as CborValue, blk[2] as CborValue];
    }) },
  { name: "x15-sign-signer-key-version-text", base: "v09-sign-two-signers", defect: "a signer's key_version is a text string",
    build: (v) => withSignerBlock(get(v, "v09-sign-two-signers"), 1, (blk) => {
      const m = mapOf(blk[0] as CborValue); m.set("key_version", "0"); return [enc(m), blk[1] as CborValue, blk[2] as CborValue];
    }) },
];

export function buildInvalidFixtures(valid: ReadonlyMap<string, Uint8Array>): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  for (const x of INVALID_FIXTURES) out.set(x.name, x.build(valid));
  return out;
}

// ---- writer --------------------------------------------------------------------------------------

if (process.argv.includes("--write") && (process.argv[1] ?? "").endsWith("cddl-fixtures.ts")) {
  mkdirSync(FIXTURE_DIR, { recursive: true });
  const valid = buildValidFixtures();
  const invalid = buildInvalidFixtures(valid);
  for (const [name, bytes] of [...valid, ...invalid]) writeFileSync(join(FIXTURE_DIR, `${name}.cbor`), bytes);
  console.log(`wrote ${String(valid.size)} valid and ${String(invalid.size)} invalid fixtures to ${FIXTURE_DIR_REL}`);
}
