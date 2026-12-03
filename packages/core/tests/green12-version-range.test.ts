// SPDX-License-Identifier: Apache-2.0
// GREEN-12 Item 4 (C11-d): issuance must not mint what verification will refuse. For key_version and bundle_version, at the REAL
// signing entrypoints (issueAttestation, issueMultiSignerAttestation) and parsing entrypoints (verifyAttestation end to end,
// parseProtectedHeaders, parseSignerProtectedHeaders, verifyMultiSignerReceipt), and at the two header builders: a value above
// Number.MAX_SAFE_INTEGER, a negative value, a non-integer, and a bigint / CBOR bignum that would round on conversion are refused
// (on the read side BEFORE any conversion to a JavaScript number); 0 and Number.MAX_SAFE_INTEGER still mint and parse round-trip
// byte-identically. A round-trip property: anything issuance accepts, parsing accepts with the same values.
// Set G12_MATRIX_OUT to a file path to write the (entrypoint x field x case -> outcome) matrix this run observed.
// Written BEFORE the change and run on an unmodified 5bad4ae extraction first. Synthetic keys only (fixed seeds, in memory).
import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";

import {
  buildCoseSign1,
  buildProtectedHeadersBytes,
  buildSignerProtectedHeadersBytes,
  buildSigStructure,
  cborDecode,
  cborEncodeDeterministic,
  ed25519PublicKey,
  ed25519Sign,
  EDDSA_ALG,
  parseCoseSign,
  parseProtectedHeaders,
  parseSignerProtectedHeaders,
  serializeKeyId,
  verifyAttestation,
  verifyMultiSignerReceipt,
} from "../src/index.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation, issueMultiSignerAttestation } from "../src/index.ts";

const SK = new Uint8Array(32).map((_, i) => (i * 5 + 29) & 0xff);
const PK = ed25519PublicKey(SK);
const MAX = Number.MAX_SAFE_INTEGER;
const TWO53 = 2n ** 53n;
type Field = "keyVersion" | "bundleVersion";
const LABEL: Record<Field, string> = { keyVersion: "key_version", bundleVersion: "bundle_version" };
/** The write-side cases (JavaScript values handed to issuance) and the read-side cases (values encoded into a header). */
const WRITE_CASES: Array<[string, unknown]> = [["above MAX_SAFE (2^53)", 2 ** 53], ["negative (-1)", -1], ["non-integer (1.5)", 1.5], ["bigint 2^53+1 (would round)", TWO53 + 1n]];
const READ_CASES: Array<[string, number | bigint | "float"]> = [["above MAX_SAFE (2^53)", TWO53], ["negative (-1)", -1], ["non-integer (half-float 1.5)", "float"], ["CBOR bignum 2^64-1 (would round)", 2n ** 64n - 1n]];
const BOUNDARY: Array<[string, number]> = [["0", 0], ["MAX_SAFE", MAX]];

const matrix: Array<{ entrypoint: string; field: string; case: string; outcome: string }> = [];
const outcome = (f: () => unknown, ok: string): string => { try { f(); return ok; } catch (e) { return `REFUSED ${(e as Error).name}`; } };
const record = (entrypoint: string, field: string, c: string, o: string): string => { matrix.push({ entrypoint, field, case: c, outcome: o }); return o; };

const base = { issuerId: "g12-v", keyVersion: 0, secretKey: SK, publicKey: PK, nonce: new Uint8Array(16).fill(0x66), counter: 1n,
  timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([3]), streamId: "g12-v" };
const headerInput = (f: Field, v: unknown) => ({ alg: EDDSA_ALG, issuerId: "g12-v", keyVersion: 0, nonce: new Uint8Array(16).fill(0x66), counter: 1n,
  timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, streamId: "s828-fixture", [f]: v }) as never; // S8-28: stream ID required

/** Protected-header bytes identical to a valid header except `f`, encoded as given (number, bigint, or a spliced half-float 1.5). */
function headerWith(f: Field, v: number | bigint | "float"): Uint8Array {
  const m = cborDecode(buildProtectedHeadersBytes(headerInput("keyVersion", 0))) as Map<unknown, unknown>;
  m.set(LABEL[f], v === "float" ? 0 : v);
  const b = cborEncodeDeterministic(m as never);
  if (v !== "float") return b;
  const key = [0x60 + LABEL[f].length, ...new TextEncoder().encode(LABEL[f])];
  for (let i = 0; i + key.length < b.length; i++) {
    if (key.every((x, j) => b[i + j] === x) && b[i + key.length] === 0x00) return Uint8Array.from([...b.subarray(0, i + key.length), 0xf9, 0x3e, 0x00, ...b.subarray(i + key.length + 1)]);
  }
  throw new Error("label not found (test setup)");
}
const signed = (protectedBytes: Uint8Array): Uint8Array => buildCoseSign1(protectedBytes, base.payload, ed25519Sign(buildSigStructure(protectedBytes, base.payload), SK));
const bundleFor = (keyVersion: number, bundleVersion: number) => ({ bundleVersion, authorizedIssuers: [{ issuerId: "g12-v", keyVersion }],
  revokedKeyIds: new Set<string>(), publicKeysByKeyId: new Map([[serializeKeyId({ issuerId: "g12-v", keyVersion }), PK]]) });

// ------------------------------------------------------------------ write side
test("write side: buildProtectedHeadersBytes refuses an unsafe key_version / bundle_version (above MAX_SAFE, negative, non-integer, bigint)", () => {
  const bad: string[] = [];
  for (const f of ["keyVersion", "bundleVersion"] as const) for (const [c, v] of WRITE_CASES) {
    const o = record("buildProtectedHeadersBytes", LABEL[f], c, outcome(() => buildProtectedHeadersBytes(headerInput(f, v)), "MINTED"));
    if (!o.startsWith("REFUSED ")) bad.push(`buildProtectedHeadersBytes ${f} ${c}: ${o}`);
  }
  assert.deepEqual(bad, []);
});
test("write side: buildSignerProtectedHeadersBytes refuses an unsafe key_version", () => {
  const bad: string[] = [];
  for (const [c, v] of WRITE_CASES) {
    const o = record("buildSignerProtectedHeadersBytes", "key_version", c, outcome(() => buildSignerProtectedHeadersBytes({ alg: EDDSA_ALG, issuerId: "g12-v", keyVersion: v as number }), "MINTED"));
    if (!o.startsWith("REFUSED ")) bad.push(`buildSignerProtectedHeadersBytes ${c}: ${o}`);
  }
  assert.deepEqual(bad, []);
});
test("write side, real signing entrypoints: issueAttestation and issueMultiSignerAttestation refuse an unsafe key_version / bundle_version", () => {
  const bad: string[] = [];
  for (const f of ["keyVersion", "bundleVersion"] as const) for (const [c, v] of WRITE_CASES) {
    const a = record("issueAttestation", LABEL[f], c, outcome(() => issueAttestation({ ...base, [f]: v } as never), "MINTED"));
    const m = record("issueMultiSignerAttestation", LABEL[f], c, outcome(() => issueMultiSignerAttestation({ ...base, [f]: v } as never), "MINTED"));
    if (!a.startsWith("REFUSED IssuanceError")) bad.push(`issueAttestation ${f} ${c}: ${a}`);
    if (!m.startsWith("REFUSED IssuanceError")) bad.push(`issueMultiSignerAttestation ${f} ${c}: ${m}`);
  }
  for (const [c, v] of WRITE_CASES) {
    const o = record("issueMultiSignerAttestation (cosigner)", "key_version", c, outcome(() => issueMultiSignerAttestation({ ...base,
      cosigners: [{ issuerId: "g12-co", keyVersion: v as number, secretKey: SK, publicKey: PK }] }), "MINTED"));
    if (!o.startsWith("REFUSED IssuanceError")) bad.push(`cosigner ${c}: ${o}`);
  }
  assert.deepEqual(bad, []);
});

// ------------------------------------------------------------------ read side (refused BEFORE conversion)
test("read side: parseProtectedHeaders refuses an unsafe key_version / bundle_version (2^53, negative, half-float 1.5, bignum 2^64-1)", () => {
  const bad: string[] = [];
  for (const f of ["keyVersion", "bundleVersion"] as const) for (const [c, v] of READ_CASES) {
    const o = record("parseProtectedHeaders", LABEL[f], c, outcome(() => parseProtectedHeaders(headerWith(f, v)), "PARSED"));
    if (o !== "REFUSED CoseSign1ParseError") bad.push(`parseProtectedHeaders ${f} ${c}: ${o}`);
  }
  assert.deepEqual(bad, []);
});
test("read side, real verify entrypoint: a correctly SIGNED receipt carrying an unsafe key_version / bundle_version does not verify (semantic false)", () => {
  const bad: string[] = [];
  for (const f of ["keyVersion", "bundleVersion"] as const) for (const [c, v] of READ_CASES) {
    const r = verifyAttestation(signed(headerWith(f, v)), { issuerId: "g12-v", keyVersion: 0 }, bundleFor(0, 0));
    const o = record("verifyAttestation", LABEL[f], c, r.composite ? "VERIFIED" : `REFUSED semantic=${String(r.axes.semantic)}`);
    if (o !== "REFUSED semantic=false") bad.push(`verifyAttestation ${f} ${c}: ${o}`);
  }
  assert.deepEqual(bad, []);
});
test("read side: parseSignerProtectedHeaders refuses an unsafe sign_protected key_version", () => {
  const bad: string[] = [];
  for (const [c, v] of READ_CASES) {
    const m = new Map<unknown, unknown>([[1, EDDSA_ALG], ["issuer_id", "g12-v"], ["key_version", v === "float" ? 0 : v]]);
    let b = cborEncodeDeterministic(m as never);
    if (v === "float") { const i = b.length - 1; assert.equal(b[i], 0x00); b = Uint8Array.from([...b.subarray(0, i), 0xf9, 0x3e, 0x00]); }
    const o = record("parseSignerProtectedHeaders", "key_version", c, outcome(() => parseSignerProtectedHeaders(b), "PARSED"));
    if (o !== "REFUSED CoseSignParseError") bad.push(`parseSignerProtectedHeaders ${c}: ${o}`);
  }
  assert.deepEqual(bad, []);
});

// ------------------------------------------------------------------ boundaries: still mint and parse, byte-identical round trip
test("boundaries 0 and MAX_SAFE: every entrypoint still mints and parses; the round trip is exact and byte-identical", () => {
  for (const f of ["keyVersion", "bundleVersion"] as const) for (const [c, v] of BOUNDARY) {
    const hb = buildProtectedHeadersBytes(headerInput(f, v));
    const h = parseProtectedHeaders(hb);
    assert.equal(h[f], v);
    assert.deepEqual(buildProtectedHeadersBytes({ ...h }), hb, "re-encoding the parsed header is byte-identical");
    record("buildProtectedHeadersBytes", LABEL[f], c, "MINTED");
    record("parseProtectedHeaders", LABEL[f], c, "PARSED");
    const kv = f === "keyVersion" ? v : 0; const bv = f === "bundleVersion" ? v : 0;
    const r1 = issueAttestation({ ...base, keyVersion: kv, bundleVersion: bv });
    const res = verifyAttestation(r1, { issuerId: "g12-v", keyVersion: kv }, bundleFor(kv, bv));
    assert.equal(res.composite, true, `issueAttestation -> verifyAttestation ${f}=${c}`);
    record("issueAttestation", LABEL[f], c, "MINTED"); record("verifyAttestation", LABEL[f], c, "VERIFIED");
    const r2 = issueMultiSignerAttestation({ ...base, keyVersion: kv, bundleVersion: bv });
    const ms = verifyMultiSignerReceipt(r2, bundleFor(kv, bv));
    assert.equal(ms.composite, true, `issueMultiSignerAttestation -> verifyMultiSignerReceipt ${f}=${c}`);
    record("issueMultiSignerAttestation", LABEL[f], c, "MINTED"); record("verifyMultiSignerReceipt", LABEL[f], c, "VERIFIED");
  }
  for (const [c, v] of BOUNDARY) {
    const b = buildSignerProtectedHeadersBytes({ alg: EDDSA_ALG, issuerId: "g12-v", keyVersion: v });
    assert.equal(parseSignerProtectedHeaders(b).keyVersion, v);
    record("buildSignerProtectedHeadersBytes", "key_version", c, "MINTED"); record("parseSignerProtectedHeaders", "key_version", c, "PARSED");
    const env = parseCoseSign(issueMultiSignerAttestation({ ...base, cosigners: [{ issuerId: "g12-co", keyVersion: v, secretKey: SK, publicKey: PK }] }));
    assert.equal(parseSignerProtectedHeaders(env.signatures[1]!.signProtectedHeaders).keyVersion, v);
    record("issueMultiSignerAttestation (cosigner)", "key_version", c, "MINTED");
  }
});

test("round-trip property: for 200 values (fixed seed) across the domain edges, issuance accepts => parsing accepts the same values; issuance refuses outside the domain", () => {
  let s = 0x12345678;
  const rnd = (): number => { s = (Math.imul(s, 1103515245) + 12345) >>> 0; return s; };
  const values: number[] = [0, 1, 255, 256, 65535, 65536, 2 ** 32 - 1, 2 ** 32, MAX - 1, MAX, MAX + 1, 2 ** 53 + 2, -1, -MAX, 0.5, 1e300, Number.NaN, Number.POSITIVE_INFINITY];
  while (values.length < 200) values.push((rnd() % 3 === 0) ? -(rnd() % 1000) : (rnd() * 2 ** 21 + rnd()) % (2 ** 54));
  for (const v of values) for (const f of ["keyVersion", "bundleVersion"] as const) {
    let minted: Uint8Array | null = null;
    try { minted = issueAttestation({ ...base, [f]: v } as never); } catch { minted = null; }
    const inDomain = Number.isSafeInteger(v) && v >= 0;
    assert.equal(minted !== null, inDomain, `${f}=${String(v)}: issuance ${minted !== null ? "accepted" : "refused"}, domain says ${String(inDomain)}`);
    if (minted !== null) {
      const res = verifyAttestation(minted, { issuerId: "g12-v", keyVersion: f === "keyVersion" ? v : 0 }, bundleFor(f === "keyVersion" ? v : 0, f === "bundleVersion" ? v : 0));
      assert.equal(res.axes.semantic, true, `${f}=${String(v)} minted but not parsed`);
      assert.equal(res.composite, true, `${f}=${String(v)} minted but did not verify`);
    }
  }
});

test("matrix file (G12_MATRIX_OUT)", () => {
  const out = process.env["G12_MATRIX_OUT"];
  if (out !== undefined && out !== "") writeFileSync(out, JSON.stringify(matrix, null, 1) + "\n");
  assert.ok(true);
});
