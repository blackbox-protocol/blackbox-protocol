// SPDX-License-Identifier: Apache-2.0
// GREEN-11 Item 1 (G10-C), standing test: with the type-checker tooling (tools/callgraph/request-reads.mjs), every property read
// of the request parameter of P8, P7 and the other functions of GREEN-10's items\1-identity-pairs.csv is enumerated, and the
// read-once rule must hold: every identity- or version-bearing field is read at most once (a read inside a loop counts as
// more than once); the request object is never both read and handed on, nor handed on twice; a caller's key id or bundle
// object goes only to a read-once helper; a caller's byte input is handed on at most once. Fails on any violation.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, "..", "..", "..");

test("read-once rule: no identity- or version-bearing request field is read more than once in P8, P7 or the listed functions", async () => {
  const tool = (await import(new URL("../../../tools/callgraph/request-reads.mjs", import.meta.url).href)) as {
    requestReads: (root: string) => Array<{ fn: string; path: string; kind: string }>;
    readOnceViolations: (rows: unknown[]) => string[];
  };
  const rows = tool.requestReads(ROOT);
  assert.ok(rows.some((r) => r.fn === "runExternalVerificationContract" && r.kind === "read"), "the tool found no reads in P8: it did not run");
  assert.ok(rows.some((r) => r.fn === "runOperationalVerification" && r.kind === "read"), "the tool found no reads in P7: it did not run");
  assert.deepEqual(tool.readOnceViolations(rows), []);
});

test("negative control: the rule reports a planted second read, a request handed on twice and a key id handed to a non-helper", async () => {
  const tool = (await import(new URL("../../../tools/callgraph/request-reads.mjs", import.meta.url).href)) as {
    requestReads: (root: string, targets: unknown[]) => unknown[];
    readOnceViolations: (rows: unknown[]) => string[];
  };
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(path.join(tmpdir(), "g11-reads-"));
  writeFileSync(path.join(dir, "f.ts"), [
    "export function runExternalVerificationContract(req: any) { const a = req.issuerId; const b = req.issuerId; verifyAttestation(req.signerKeyId); return [a, b]; }",
    "export function assertReplayDeterminism(input: any) { f(input); f(input); }",
    "function f(x: any) { return x; }",
    "function verifyAttestation(x: any) { return x; }",
  ].join("\n"));
  const v = tool.readOnceViolations(tool.requestReads(dir, [
    { file: "f.ts", fn: "runExternalVerificationContract", param: 0 }, { file: "f.ts", fn: "assertReplayDeterminism", param: 0 },
  ]));
  assert.ok(v.some((x) => x.includes("issuerId read 2 times")), v.join("\n"));
  assert.ok(v.some((x) => x.includes("signerKeyId object is handed to verifyAttestation")), v.join("\n"));
  assert.ok(v.some((x) => x.includes("handed to helpers 2 times")), v.join("\n"));
});
