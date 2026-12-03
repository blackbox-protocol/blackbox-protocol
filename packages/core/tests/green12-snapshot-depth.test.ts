// SPDX-License-Identifier: Apache-2.0
// GREEN-12 Item 3 (Chair finding C11-c): the snapshot of verification inputs must reach BELOW the top level. At the real entrypoints
// P8 (runExternalVerificationContract), P7 (runOperationalVerification) and P9 (adjudicateReplayAttempt): getters and Proxies one
// level down, and MUTATION AFTER CAPTURE while verification is in flight (an issuer record, the registry revocation Set, the
// counter Map, the past-observation Set, key bytes, attestation bytes), must not give one value to a check and another to the
// decision. Every case must end EITHER in a rejection OR in a result identical to the run on the honest input that the snapshot
// saw (the stored contents / the first value read). Positive controls: frozen ordinary inputs give the same bytes as 5bad4ae.
// Written BEFORE the change and run on an unmodified 5bad4ae extraction first. Synthetic keys only (fixed seeds, in memory).
import { test } from "node:test";
import assert from "node:assert/strict";

import { ed25519PublicKey, serializeKeyId } from "../src/index.ts";
import type { TrustAnchorBundle } from "../src/index.ts";
import { runExternalVerificationContract } from "../src/external-verifier.ts";
import { runOperationalVerification } from "../src/operational-verifier.ts";
import { adjudicateReplayAttempt, buildReplayKey } from "../src/replay-adjudication.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../src/legacy-issuance.ts";

const sk = (seed: number) => new Uint8Array(32).map((_, i) => (seed * 19 + i + 7) & 0xff);
const S = { sk: sk(81), id: { issuerId: "g12-s", keyVersion: 0 } };
const SPK = ed25519PublicKey(S.sk);
const OTHER_PK = ed25519PublicKey(sk(82));
const KID = serializeKeyId(S.id);
const NONCE_HEX = "63".repeat(16);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const att = (): Uint8Array => issueAttestation({ issuerId: "g12-s", keyVersion: 0, secretKey: S.sk, publicKey: SPK, nonce: new Uint8Array(16).fill(0x63),
  counter: 5n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([9]) });
const bundle = (o: { keys?: Map<string, Uint8Array>; revoked?: Set<string> } = {}): TrustAnchorBundle => ({
  bundleVersion: 0, authorizedIssuers: [{ ...S.id }], revokedKeyIds: o.revoked ?? new Set<string>(), publicKeysByKeyId: o.keys ?? new Map([[KID, SPK]]),
});
type Node = { issuerId: string; keyVersion: number; publicKeyHex: string; bundleVersion: number; status: "ACTIVE" | "REVOKED" };
const node = (): Node => ({ issuerId: "g12-s", keyVersion: 0, publicKeyHex: hex(SPK), bundleVersion: 0, status: "ACTIVE" });
type Entry = { bundle: TrustAnchorBundle; nodes: unknown[]; edges: unknown[]; rootIssuerId: string; rootKeyVersion: number };
const entry = (o: { nodes?: unknown[]; revoked?: Set<string> } = {}): Entry =>
  ({ bundle: bundle(o.revoked === undefined ? {} : { revoked: o.revoked }), nodes: o.nodes ?? [node()], edges: [], rootIssuerId: "g12-s", rootKeyVersion: 0 });
const registry = (e: unknown) => ({ registryVersion: 1 as const, entries: new Map([[0, e]]) }) as never;

const j = (v: unknown): string => JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? `${x.toString()}n` : x instanceof Set ? [...x] : x));
function p8(reg: unknown, b: TrustAnchorBundle = bundle(), bytes: Uint8Array = att()) {
  return runExternalVerificationContract({ requestVersion: 1, attestationBytes: bytes, signerKeyId: S.id, issuerId: "g12-s", keyVersion: 0,
    trustAnchorVersion: "tav", trustAnchorBundle: b, registry: reg as never });
}
function p7(reg: unknown, o: { past?: Set<string>; last?: Map<string, bigint>; b?: TrustAnchorBundle } = {}) {
  return runOperationalVerification({ requestVersion: 1, attestationBytes: att(), signerKeyId: S.id, issuerId: "g12-s", keyVersion: 0,
    trustAnchorVersion: "tav", trustAnchorBundle: o.b ?? bundle(), registry: reg as never, bundleVersion: 0, nonceHex: NONCE_HEX, counter: 5n,
    pastObservations: o.past ?? new Set<string>(), lastSeenCounterByKeyId: o.last ?? new Map([[KID, 1n]]) });
}
/** Either a rejection (throw), or exactly the honest run's result. Returns which. */
function rejectionOrSame(what: string, tricky: () => unknown, honest: () => unknown): "REJECTED" | "SAME" {
  let t: string;
  try { t = j(tricky()); } catch { console.log(`OUTCOME ${what}: REJECTED`); return "REJECTED"; }
  assert.equal(t, j(honest()), `${what}: the result mixes values (it is neither a rejection nor the honest run's result)`);
  console.log(`OUTCOME ${what}: SAME as the honest run`);
  return "SAME";
}

// --- flipping fixtures
/** A Set whose has() answers false on the first call and true afterwards; its stored contents are empty. */
class FlipSet extends Set<string> { n = 0; override has(_v: string): boolean { this.n += 1; return this.n > 1; } }
/** A Map whose get() returns the stored value on the first call and `later` afterwards. */
class FlipMap extends Map<string, Uint8Array> { n = 0; constructor(e: Array<[string, Uint8Array]>, private readonly later: Uint8Array) { super(e); }
  override get(k: string): Uint8Array | undefined { this.n += 1; return this.n > 1 ? this.later : super.get(k); } }
/** A node whose `field` reads `first` once and `later` afterwards. */
function flipNode<K extends keyof Node>(field: K, first: Node[K], later: Node[K]): Node {
  const n = node() as Record<string, unknown>; let reads = 0;
  Object.defineProperty(n, field, { enumerable: true, get: () => { reads += 1; return reads > 1 ? later : first; } });
  return n as Node;
}

// ------------------------------------------------------------------ P8
test("P8 getter: the registry's revocation Set answers not-revoked on the check read and revoked afterwards: rejection or the honest result", () => {
  rejectionOrSame("P8 registry revocation set", () => p8(registry(entry({ revoked: new FlipSet() }))), () => p8(registry(entry())));
});
test("P8 getter: an issuer record's status reads ACTIVE once and REVOKED afterwards: rejection or the honest result", () => {
  rejectionOrSame("P8 node status", () => p8(registry(entry({ nodes: [flipNode("status", "ACTIVE", "REVOKED")] }))), () => p8(registry(entry())));
});
test("P8 getter: a nested keyVersion (registry record) reads 0 once and 1 afterwards: rejection or the honest result", () => {
  rejectionOrSame("P8 nested keyVersion", () => p8(registry(entry({ nodes: [flipNode("keyVersion", 0, 1)] }))), () => p8(registry(entry())));
});
test("P8 Proxy: a registry entry that hands out different `nodes` after 1 read: rejection or the honest result", () => {
  const e = entry(); let reads = 0;
  const px = new Proxy(e, { get: (t, k, r) => (k === "nodes" ? ((reads += 1) > 1 ? [] : t.nodes) : Reflect.get(t, k, r)) });
  rejectionOrSame("P8 proxy nodes", () => p8(registry(px)), () => p8(registry(entry())));
});
test("P8 getter: the request bundle's public-key map returns the issuer key on the check read and another key afterwards: rejection or the honest result", () => {
  rejectionOrSame("P8 key map", () => p8(registry(entry()), bundle({ keys: new FlipMap([[KID, SPK]], OTHER_PK) })), () => p8(registry(entry())));
});
test("P8 mutation after capture, in flight: key bytes changed in place, the registry revocation Set gains and loses the signer, an attestation byte is written: the decision is unchanged", () => {
  const keyBytes = Uint8Array.from(SPK); const bytes = att(); const revoked = new Set<string>(); let reads = 0;
  const e = entry({ revoked });
  Object.defineProperty(e, "rootIssuerId", { enumerable: true, get: () => {
    reads += 1;
    if (reads === 1) { keyBytes[0] = (keyBytes[0] ?? 0) ^ 0xff; revoked.add(KID); bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0xff; } else revoked.delete(KID);
    return "g12-s";
  } });
  const b = bundle({ keys: new Map([[KID, keyBytes]]) });
  const honest = p8(registry(entry()));
  const tricky = p8(registry(e), b, bytes);
  assert.equal(j(tricky), j(honest), "the in-flight mutations changed the P8 result");
});
const P8_TRANSCRIPT_5BAD4AE =
  "a96461786573a765636861696e6d6e6f745f6576616c7561746564667265706c61796d6e6f745f6576616c75617465646873656d616e746963f56874656d706f72616cf56a7265766f636174696f6ef56d617574686f72697a6174696f6ef56d63727970746f67726170686963f5686973737565724964656731322d7369636f6d706f73697465f56a6b657956657273696f6e006c6661696c757265436f6465738178184c45474143595f53545245414d5f49445f4d495353494e476e7472616e736372697074486173687840333932373366343166636439343938323463623666383163633663616438343335663762323566303431623234333230653739613666623136623061636233636f6174746573746174696f6e48617368784065306132646531343236613864383163343032373330386130393762336364633737346133616636393161393362636633323161383661363563353538316130717472616e73637269707456657273696f6e01727472757374416e63686f7256657273696f6e63746176";
test("P8 positive control: a frozen ordinary bundle and registry: FINALIZED, transcript bytes equal 5bad4ae's", () => {
  const r = p8(registry(Object.freeze(entry())), Object.freeze(bundle()));
  assert.equal(r.session.state, "FINALIZED");
  assert.equal(r.serializedTranscriptHex, P8_TRANSCRIPT_5BAD4AE);
});

// ------------------------------------------------------------------ P7
/** An entry whose rootIssuerId getter runs `onFirst` at its first read (late in the pipeline: lineage resolution). */
function entryWithHook(onFirst: () => void, o: { revoked?: Set<string> } = {}): Entry {
  const e = entry(o); let reads = 0;
  Object.defineProperty(e, "rootIssuerId", { enumerable: true, get: () => { reads += 1; if (reads === 1) onFirst(); return "g12-s"; } });
  return e;
}
test("P7 mutation after capture, in flight: the counter Map is changed: the decision is unchanged", () => {
  const last = new Map([[KID, 1n]]);
  const tricky = p7(registry(entryWithHook(() => { last.set(KID, 99n); })), { last });
  assert.equal(j(tricky), j(p7(registry(entry()))), "a counter written in flight changed the P7 result");
});
test("P7 mutation after capture, in flight: the past-observation Set gains this attempt's replay key: the decision is unchanged", () => {
  const past = new Set<string>();
  const tricky = p7(registry(entryWithHook(() => { past.add(buildReplayKey(S.id, NONCE_HEX, 5n)); })), { past });
  assert.equal(j(tricky), j(p7(registry(entry()))), "an observation added in flight changed the P7 result");
});
test("P7 mutation after capture, in flight: the registry revocation Set gains the signer: the decision is unchanged", () => {
  const revoked = new Set<string>();
  const tricky = p7(registry(entryWithHook(() => { revoked.add(KID); }, { revoked })));
  assert.equal(j(tricky), j(p7(registry(entry()))), "a revocation added in flight changed the P7 result");
});
test("P7 getter: an issuer record's status reads ACTIVE once and REVOKED afterwards: rejection or the honest result", () => {
  rejectionOrSame("P7 node status", () => p7(registry(entry({ nodes: [flipNode("status", "ACTIVE", "REVOKED")] }))), () => p7(registry(entry())));
});
const P7_RESULT_5BAD4AE =
  "a96461786573a765636861696e6d6e6f745f6576616c7561746564667265706c61796d6e6f745f6576616c75617465646873656d616e746963f56874656d706f72616cf56a7265766f636174696f6ef56d617574686f72697a6174696f6ef56d63727970746f67726170686963f5686973737565724964656731322d7369636f6d706f73697465f56a6b657956657273696f6e006c6661696c757265436f6465738178184c45474143595f53545245414d5f49445f4d495353494e476e7472616e736372697074486173687840333932373366343166636439343938323463623666383163633663616438343335663762323566303431623234333230653739613666623136623061636233636f6174746573746174696f6e48617368784065306132646531343236613864383163343032373330386130393762336364633737346133616636393161393362636633323161383661363563353538316130717472616e73637269707456657273696f6e01727472757374416e63686f7256657273696f6e63746176|ed2205033a345962ccb4af12b1da0843cfb2f67fc8e653771e832505c75e67cd";
test("P7 positive control: frozen ordinary inputs: FINALIZED, transcript and adjudication digest equal 5bad4ae's", () => {
  const r = p7(registry(Object.freeze(entry())), { b: Object.freeze(bundle()) });
  assert.equal(r.executionState, "FINALIZED");
  assert.equal(`${r.serializedTranscriptHex}|${r.adjudication.transcript.adjudicationDigest}`, P7_RESULT_5BAD4AE);
});

// ------------------------------------------------------------------ P9
test("P9 getter: an issuer record's keyVersion reads 0 once and 1 afterwards (adjudicateReplayAttempt): rejection or the honest result", () => {
  const run = (reg: unknown) => adjudicateReplayAttempt({ attestationHash: "00".repeat(32), signerKeyId: S.id, nonceHex: NONCE_HEX, counter: 5n,
    registry: reg as never, bundleVersion: 0, verifierComposite: true, pastObservations: new Set<string>(), lastSeenCounterByKeyId: new Map([[KID, 1n]]) });
  rejectionOrSame("P9 nested keyVersion", () => run(registry(entry({ nodes: [flipNode("keyVersion", 0, 1)] }))), () => run(registry(entry())));
});

// ------------------------------------------------------------------ GREEN-12 Item 8 prep: key bytes are copied (added after Item 3)
test("P8 mutation after capture: the issuer key bytes are changed in place after the key map was read (during the revocation read): the decision is unchanged", () => {
  const keyBytes = Uint8Array.from(SPK);
  const b = { bundleVersion: 0, authorizedIssuers: [{ ...S.id }], publicKeysByKeyId: new Map([[KID, keyBytes]]) } as Record<string, unknown>;
  Object.defineProperty(b, "revokedKeyIds", { enumerable: true, get: () => { keyBytes[0] = (keyBytes[0] ?? 0) ^ 0xff; return new Set<string>(); } });
  const tricky = p8(registry(entry()), b as unknown as TrustAnchorBundle);
  assert.equal(j(tricky), j(p8(registry(entry()))), "a key byte written after the key map was read changed the P8 result");
});
