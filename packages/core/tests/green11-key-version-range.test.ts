// SPDX-License-Identifier: Apache-2.0
// GREEN-11 Item 7a (O1, GREEN-10 deviation G10-6): a protected-header key_version outside the safe-integer range must be
// REJECTED at parse. Before, parseProtectedHeaders / parseSignerProtectedHeaders converted it with Number(...), so 2^53 and
// 2^53 + 1 both became 9007199254740992 and two different header values compared equal. Values tested: 2^53 - 1 (accepted,
// exact), 2^53, 2^53 + 1, a huge value (rejected), a negative and a non-integer (rejected, as before).
// Written BEFORE the change and run on an unmodified dee3129 extraction first. Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildCoseSign1,
  buildProtectedHeadersBytes,
  buildSigStructure,
  cborDecode,
  cborEncodeDeterministic,
  ed25519PublicKey,
  ed25519Sign,
  EDDSA_ALG,
  parseCoseSign1,
  parseProtectedHeaders,
  serializeKeyId,
  verifyAttestation,
} from "../src/index.ts";
import * as core from "../src/index.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation } from "../src/index.ts";

const SK = new Uint8Array(32).map((_, i) => (i * 3 + 11) & 0xff);
const PK = ed25519PublicKey(SK);
const LABEL_KEY_VERSION = "key_version";
const base = (): Map<unknown, unknown> => cborDecode(buildProtectedHeadersBytes({
  alg: EDDSA_ALG, issuerId: "kv", keyVersion: 0, nonce: new Uint8Array(16).fill(3), counter: 1n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0,
  streamId: "s828-fixture", // S8-28: the exported builder requires a stream ID
})) as Map<unknown, unknown>;
/** Protected-header bytes identical to a valid header except key_version, encoded as given (number or bigint). */
function headerWith(keyVersion: number | bigint): Uint8Array {
  const m = base();
  assert.ok(m.has(LABEL_KEY_VERSION), "the header map has no key_version label (test setup)");
  m.set(LABEL_KEY_VERSION, keyVersion);
  return cborEncodeDeterministic(m as Parameters<typeof cborEncodeDeterministic>[0]);
}
const parse = (b: Uint8Array): string => {
  try { return `OK ${String(parseProtectedHeaders(b).keyVersion)}`; } catch (e) { return `REJECTED ${(e as Error).name}`; }
};
const TWO53 = 2n ** 53n;

test("key_version 2^53 - 1 (the largest safe integer) is accepted and read exactly", () => {
  assert.equal(parse(headerWith(TWO53 - 1n)), `OK ${String(Number.MAX_SAFE_INTEGER)}`);
  assert.equal(parse(headerWith(Number.MAX_SAFE_INTEGER)), `OK ${String(Number.MAX_SAFE_INTEGER)}`);
});

test("key_version 2^53, 2^53 + 1 and a huge value are REJECTED at parse (no rounding to a neighbouring value)", () => {
  for (const v of [TWO53, TWO53 + 1n, 2n ** 64n - 1n]) assert.equal(parse(headerWith(v)), "REJECTED CoseSign1ParseError", `key_version ${String(v)}`);
});

test("two different out-of-range header values no longer compare equal: both are rejected", () => {
  const a = parse(headerWith(TWO53)); const b = parse(headerWith(TWO53 + 1n));
  assert.ok(!(a.startsWith("OK") && a === b), `2^53 and 2^53 + 1 parsed to the same keyVersion (${a})`);
  assert.equal(a, "REJECTED CoseSign1ParseError"); assert.equal(b, "REJECTED CoseSign1ParseError");
});

/** The deterministic encoder refuses floats, so the non-integer case is built by splicing a CBOR half-float 1.5 (f9 3e 00) in
 *  place of the one-byte key_version value 0 of a valid header. */
function headerWithFloatKeyVersion(): Uint8Array {
  const b = headerWith(0);
  const key = [0x6b, ...new TextEncoder().encode("key_version")];
  for (let i = 0; i + key.length < b.length; i++) {
    if (key.every((x, j) => b[i + j] === x) && b[i + key.length] === 0x00) {
      return Uint8Array.from([...b.subarray(0, i + key.length), 0xf9, 0x3e, 0x00, ...b.subarray(i + key.length + 1)]);
    }
  }
  throw new Error("key_version value not found (test setup)");
}

test("a negative and a non-integer key_version are rejected (as before)", () => {
  assert.equal(parse(headerWith(-1)), "REJECTED CoseSign1ParseError");
  assert.equal(parse(headerWithFloatKeyVersion()), "REJECTED CoseSign1ParseError");
});

test("end to end: a correctly signed receipt whose key_version is 2^53 + 1 does not verify for signer key version 2^53", () => {
  const protectedBytes = headerWith(TWO53 + 1n);
  const payload = new Uint8Array([7]);
  const receipt = buildCoseSign1(protectedBytes, payload, ed25519Sign(buildSigStructure(protectedBytes, payload), SK));
  const kid = { issuerId: "kv", keyVersion: 2 ** 53 }; // Number(2^53 + 1) rounds to this value
  const bundle = { bundleVersion: 0, authorizedIssuers: [kid], publicKeysByKeyId: new Map([[serializeKeyId(kid), PK]]), revokedKeyIds: new Set<string>() };
  const v = verifyAttestation(receipt, kid, bundle, { currentTimestamp: "2026-06-02T00:00:00Z" });
  assert.equal(v.composite, false, "a header naming key version 2^53 + 1 verified as key version 2^53");
  assert.equal(v.axes.semantic, false);
});

test("multi-signer sign_protected: key_version 2^53 + 1 is rejected, 2^53 - 1 accepted", () => {
  const f = (core as unknown as Record<string, unknown>)["parseSignerProtectedHeaders"] as ((b: Uint8Array) => { keyVersion: number }) | undefined;
  assert.equal(typeof f, "function", "parseSignerProtectedHeaders is not exported");
  const sp = (kv: number | bigint) => cborEncodeDeterministic(new Map<unknown, unknown>([[1, EDDSA_ALG], ["issuer_id", "kv"], ["key_version", kv]]) as Parameters<typeof cborEncodeDeterministic>[0]);
  assert.equal(f!(sp(TWO53 - 1n)).keyVersion, Number.MAX_SAFE_INTEGER);
  assert.throws(() => f!(sp(TWO53 + 1n)), (e: unknown) => (e as Error).name === "CoseSignParseError");
});

test("issuance range: whatever issueAttestation accepts for keyVersion, the receipt either parses back to exactly that value or is refused", () => {
  for (const kv of [0, 1, Number.MAX_SAFE_INTEGER, 2 ** 53, 2 ** 60]) {
    let receipt: Uint8Array | undefined;
    try {
      receipt = issueAttestation({ issuerId: "kv", keyVersion: kv, secretKey: SK, publicKey: PK, nonce: new Uint8Array(16).fill(5), counter: 1n,
        timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "g11-kv" });
    } catch { continue; } // refused at issuance
    const got = parse(parseCoseSign1(receipt).protectedHeaders);
    assert.ok(got === `OK ${String(kv)}` && Number.isSafeInteger(kv) || got.startsWith("REJECTED"), `keyVersion ${String(kv)}: issued, then parsed as ${got}`);
  }
});
