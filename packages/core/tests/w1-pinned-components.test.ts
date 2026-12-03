// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol
// W1 regression tests for the pinned-component check (NOT CONNECTED module). The historical defect:
// an absent pinned component file was skipped silently and the match flag stayed true.
import { test } from "node:test";
import assert from "node:assert/strict";

import { sha256 } from "../src/index.ts";
import { checkComponentIdentityList, checkPinnedComponents } from "../src/pinned-components.ts";
import type { ComponentReader } from "../src/pinned-components.ts";

const enc = new TextEncoder();
const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const A = enc.encode("component A bytes");
const B = enc.encode("component B bytes");
const files = new Map<string, Uint8Array>([["/pin/a.py", A], ["/pin/b.py", B]]);
const reader: ComponentReader = (p) => files.get(p) ?? null;

function real(name: string, path: string, bytes: Uint8Array, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { identity_kind: "real_file_sha256", logical_name: name, artifact_path: path, artifact_sha256: hex(sha256(bytes)), byte_length: bytes.length, ...extra };
}
const synth = (name: string): Record<string, unknown> => ({
  identity_kind: "synthetic_placeholder", logical_name: name, artifact_path: `synthetic://ES1/${name}`, artifact_sha256: "0".repeat(64), byte_length: 3,
});
const codes = (r: { findings: ReadonlyArray<{ code: string }> }): string[] => r.findings.map((f) => f.code);

test("W1-PIN required component present and matching: ok", () => {
  const r = checkPinnedComponents([real("A", "/pin/a.py", A), real("B", "/pin/b.py", B)], reader);
  assert.equal(r.ok, true); assert.deepEqual(r.findings, []); assert.equal(r.requiredCount, 2);
  assert.deepEqual(r.checks.map((c) => c.status), ["MATCH", "MATCH"]);
});

test("W1-PIN-NEG required component ABSENT is an explicit failure (historical silent-skip defect)", () => {
  const r = checkPinnedComponents([real("A", "/pin/a.py", A), real("GONE", "/pin/gone.py", enc.encode("x"))], reader);
  assert.equal(r.ok, false);
  assert.deepEqual(codes(r), ["PINNED_COMPONENT_MISSING"]);
  assert.equal(r.findings[0]?.logicalName, "GONE");
  assert.equal(r.checks.find((c) => c.logicalName === "GONE")?.status, "MISSING");
});

test("W1-PIN-NEG the only required component absent: not ok, never an empty-success", () => {
  const r = checkPinnedComponents([real("GONE", "/pin/gone.py", A)], reader);
  assert.equal(r.ok, false); assert.deepEqual(codes(r), ["PINNED_COMPONENT_MISSING"]);
});

test("W1-PIN-NEG component present with the wrong hash", () => {
  const r = checkPinnedComponents([real("A", "/pin/a.py", enc.encode("different bytes"), { byte_length: A.length })], reader);
  assert.equal(r.ok, false); assert.deepEqual(codes(r), ["PINNED_COMPONENT_HASH_MISMATCH"]);
});

test("W1-PIN-NEG byte_length that disagrees with a matching hash input is refused", () => {
  const r = checkPinnedComponents([real("A", "/pin/a.py", A, { byte_length: A.length + 1 })], reader);
  assert.equal(r.ok, false); assert.deepEqual(codes(r), ["PINNED_COMPONENT_LENGTH_MISMATCH"]);
});

test("W1-PIN-NEG reader that throws, or returns a non-bytes value, is UNREADABLE (not skipped)", () => {
  const thrower: ComponentReader = () => { throw new Error("EACCES"); };
  const r1 = checkPinnedComponents([real("A", "/pin/a.py", A)], thrower);
  assert.equal(r1.ok, false); assert.deepEqual(codes(r1), ["PINNED_COMPONENT_UNREADABLE"]);
  const wrong = (() => "not bytes") as unknown as ComponentReader;
  const r2 = checkPinnedComponents([real("A", "/pin/a.py", A)], wrong);
  assert.equal(r2.ok, false); assert.deepEqual(codes(r2), ["PINNED_COMPONENT_UNREADABLE"]);
});

test("W1-PIN-NEG malformed required entries: missing/blank fields, bad hash, bad length", () => {
  const good = real("A", "/pin/a.py", A);
  const variants: Array<Record<string, unknown>> = [
    { ...good, logical_name: "" },
    { ...good, artifact_path: undefined },
    { ...good, artifact_sha256: undefined },
    { ...good, artifact_sha256: "ABCDEF" },
    { ...good, artifact_sha256: hex(sha256(A)).toUpperCase() },
    { ...good, byte_length: -1 },
    { ...good, byte_length: 1.5 },
    { ...good, byte_length: "17" },
  ];
  for (const v of variants) {
    const r = checkPinnedComponents([v], reader);
    assert.equal(r.ok, false, JSON.stringify(v));
    assert.ok(codes(r).includes("PIN_ENTRY_MALFORMED"), JSON.stringify(v));
    assert.equal(r.requiredCount, 0);
  }
});

test("W1-PIN-NEG unknown or absent identity_kind is a finding, never ignored", () => {
  const r1 = checkPinnedComponents([real("A", "/pin/a.py", A), { ...real("B", "/pin/b.py", B), identity_kind: "optional_file" }], reader);
  assert.equal(r1.ok, false); assert.deepEqual(codes(r1), ["PIN_ENTRY_UNKNOWN_KIND"]);
  const { identity_kind: _drop, ...noKind } = real("B", "/pin/b.py", B);
  void _drop;
  const r2 = checkPinnedComponents([real("A", "/pin/a.py", A), noKind], reader);
  assert.equal(r2.ok, false); assert.deepEqual(codes(r2), ["PIN_ENTRY_UNKNOWN_KIND"]);
});

test("W1-PIN-NEG pin list shape: not an array, empty, non-object entry, only placeholders", () => {
  for (const bad of [undefined, null, {}, "x", 7]) {
    const r = checkPinnedComponents(bad, reader);
    assert.equal(r.ok, false); assert.deepEqual(codes(r), ["PIN_LIST_NOT_ARRAY"]);
  }
  const empty = checkPinnedComponents([], reader);
  assert.equal(empty.ok, false); assert.deepEqual(codes(empty), ["PIN_LIST_EMPTY"]);
  const nonObj = checkPinnedComponents([real("A", "/pin/a.py", A), null, 5], reader);
  assert.equal(nonObj.ok, false); assert.deepEqual(codes(nonObj), ["PIN_ENTRY_MALFORMED", "PIN_ENTRY_MALFORMED"]);
  const onlySynth = checkPinnedComponents([synth("fixture"), synth("adapter")], reader);
  assert.equal(onlySynth.ok, false); assert.deepEqual(codes(onlySynth), ["NO_REQUIRED_COMPONENT"]);
});

test("W1-PIN optional vs required: synthetic placeholders are recorded as NOT_FILE_BACKED and do not mask a missing required file", () => {
  const ok = checkPinnedComponents([real("A", "/pin/a.py", A), synth("fixture"), synth("adapter")], reader);
  assert.equal(ok.ok, true); assert.equal(ok.requiredCount, 1); assert.equal(ok.notFileBackedCount, 2);
  assert.deepEqual(ok.checks.map((c) => c.status), ["MATCH", "NOT_FILE_BACKED", "NOT_FILE_BACKED"]);
  const missing = checkPinnedComponents([real("GONE", "/pin/gone.py", A), synth("fixture")], reader);
  assert.equal(missing.ok, false); assert.deepEqual(codes(missing), ["PINNED_COMPONENT_MISSING"]);
});

test("W1-PIN-NEG a file-backed component cannot be downgraded to a placeholder by naming a real path", () => {
  const downgraded = { ...synth("A"), artifact_path: "/pin/a.py" };
  const r = checkPinnedComponents([real("B", "/pin/b.py", B), downgraded], reader);
  assert.equal(r.ok, false); assert.deepEqual(codes(r), ["PIN_ENTRY_MALFORMED"]); assert.equal(r.notFileBackedCount, 0);
});

test("W1-PIN every finding is reported, not just the first", () => {
  const r = checkPinnedComponents([
    real("GONE", "/pin/gone.py", A),
    real("BAD", "/pin/b.py", enc.encode("nope"), { byte_length: B.length }),
    { identity_kind: "weird" },
  ], reader);
  assert.deepEqual(codes(r), ["PINNED_COMPONENT_MISSING", "PINNED_COMPONENT_HASH_MISMATCH", "PIN_ENTRY_UNKNOWN_KIND"]);
});

test("W1-PIN the component-identity list treats every entry as required (no placeholder kind)", () => {
  const ok = checkComponentIdentityList([real("A", "/pin/a.py", A), real("B", "/pin/b.py", B)].map(({ identity_kind: _k, ...r }) => (void _k, r)), reader);
  assert.equal(ok.ok, true); assert.equal(ok.requiredCount, 2);
  const miss = checkComponentIdentityList([{ logical_name: "GONE", artifact_path: "/pin/gone.py", artifact_sha256: hex(sha256(A)) }], reader);
  assert.equal(miss.ok, false); assert.deepEqual(codes(miss), ["PINNED_COMPONENT_MISSING"]);
  assert.deepEqual(codes(checkComponentIdentityList(undefined, reader)), ["PIN_LIST_NOT_ARRAY"]);
  assert.deepEqual(codes(checkComponentIdentityList([], reader)), ["PIN_LIST_EMPTY"]);
});

test("W1-PIN module is NOT CONNECTED: absent from the public index", async () => {
  const idx = await import("../src/index.ts");
  assert.equal("checkPinnedComponents" in idx, false);
  assert.equal("checkComponentIdentityList" in idx, false);
});
