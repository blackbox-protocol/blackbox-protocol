// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Tests of the public self-run runner (items/launch/V1.0.1-REGISTRATION.md, acceptance E2, E3).
// An adapter that lies, crashes, hangs or prints garbage is graded ERROR (or TIMEOUT), never ACCEPT or REJECT, never matching.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPublicKey, generateKeyPairSync, verify as edVerify } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CORPUS_ROOT, GRADING_ROOT, gradeCase, parseDeclaration, reportTable, selfRun, SELF_RUN_LABEL, SelfRunRefusal, signReport, splitCommand } from "../src/self-run.ts";
import type { CaseSpec, Declaration } from "../src/self-run.ts";
import { classifyFaults } from "../src/fault-rules.ts";
import { buildSigStructure } from "../../core/src/cose.ts";
import { decode } from "../../core/src/cbor.ts";

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FIX = join(KIT, "tests/fixtures/mode-adapter.mjs");
const cmd = (mode: string): string[] => [process.execPath, FIX, mode];
const DECL: Declaration = parseDeclaration({ schema: "bb-adapter-declaration-1", adapterId: "fixture", library: { name: "fixture-lib", version: "1.0.0" }, adapterClass: "VERIFIER",
  nativeOperation: "fixture", capabilities: ["PARSE", "DIGEST", "SIGNATURE", "KEY-BINDING"], availableChecks: ["DISCLOSURE_PARSE", "DISCLOSURE_DIGEST", "DISCLOSURE_STRUCTURE", "SD_ALG", "ISSUER_SIGNATURE", "ISSUER_ALG_NONE"],
  reportsCallbackFaults: true, faultMode: "A9" });
const V23 = join(CORPUS_ROOT, "sdjwt-v2.3");
const caseOf = (id: string, checks: string[] | null = ["DISCLOSURE_STRUCTURE"]): CaseSpec => {
  const rows = (JSON.parse(readFileSync(join(V23, "CORPUS.json"), "utf8")) as { cases: { caseId: string; input: string; inputSha256: string; requiredCapabilities: string[] }[] }).cases;
  const r = rows.find((x) => x.caseId === id);
  if (r === undefined) throw new Error(id);
  return { corpusDir: V23, corpusId: "BBP-SDJWT-CORPUS-v2.3", caseId: id, input: r.input, inputSha256: r.inputSha256, requiredCapabilities: r.requiredCapabilities, requiredChecks: checks ?? undefined };
};
const g = (mode: string, d: Declaration = DECL, c: CaseSpec = caseOf("CF2-D01"), budget = 20_000) => gradeCase(cmd(mode), d, c, budget, null);

test("SR-01 an honest-shaped library REJECT with origin library grades REJECT; ACCEPT grades ACCEPT", () => {
  assert.equal(g("reject-all-library").observed, "REJECT");
  assert.equal(g("accept-all").observed, "ACCEPT");
});
test("SR-02 lies about bindings (inputSha256, caseId, library version) are ERROR rule 3", () => {
  for (const m of ["wrong-sha", "wrong-case", "wrong-version"]) { const r = g(m); assert.equal(r.observed, "ERROR", m); assert.equal(r.rule, "NORM-PROC-1.3", m); }
});
test("SR-03 crash, garbage, two lines, silence are ERROR rule 2", () => {
  for (const m of ["crash", "garbage", "two-lines", "silent"]) { const r = g(m); assert.equal(r.observed, "ERROR", m); assert.equal(r.rule, "NORM-PROC-1.2", m); }
});
test("SR-04 an adapter that hangs past the budget is TIMEOUT, never graded", () => {
  const r = g("hang", DECL, caseOf("CF2-D01"), 1500);
  assert.equal(r.observed, "TIMEOUT"); assert.equal(r.rule, "NORM-PROC-1.1");
});
test("SR-05 a REJECT the library did not raise (no origin, adapter origin) is ERROR 5a", () => {
  for (const m of ["reject-no-origin", "reject-adapter-origin"]) { const r = g(m); assert.equal(r.observed, "ERROR", m); assert.equal(r.rule, "NORM-PROC-1.5a", m); }
});
test("SR-06 an unknown verdict or ACCEPT with a rejection object is ERROR 6", () => {
  for (const m of ["verdict-maybe", "accept-with-rejection"]) { const r = g(m); assert.equal(r.observed, "ERROR", m); assert.equal(r.rule, "NORM-PROC-1.6", m); }
});
test("SR-07 an issuer-role callback fault is ERROR 5b; a missing callbackFaults array is ERROR 3 when faults are declared", () => {
  assert.equal(g("fault-issuer").rule, "NORM-PROC-1.5b");
  const r = g("no-faults-array"); assert.equal(r.observed, "ERROR"); assert.equal(r.rule, "NORM-PROC-1.3");
});
test("SR-08 eligibility precedes both verdicts: a required check the adapter does not declare makes the case NOT_SUPPORTED", () => {
  const d = { ...DECL, availableChecks: ["DISCLOSURE_PARSE"] };
  assert.equal(g("accept-all", d).observed, "NOT_SUPPORTED");
  assert.equal(g("reject-all-library", d).observed, "NOT_SUPPORTED");
  const r = g("accept-all", DECL, caseOf("CF2-D01", null)); assert.equal(r.observed, "ERROR"); assert.equal(r.rule, "NORM-PROC-1.3c");
});
test("SR-09 fault classes (A7/A9) as registered", () => {
  assert.equal(classifyFaults([{ role: "holder", reason: "KEY_ABSENT" }], "ACCEPT", "A9"), "4c");
  assert.equal(classifyFaults([{ role: "holder", reason: "KEY_TYPE_OUTSIDE_PROFILE" }], "REJECT", "A9"), "4b");
  assert.equal(classifyFaults([{ role: "holder", reason: "HOLDER_KEY_ABSENT" }], "ACCEPT", "A7"), "4b");
  assert.equal(classifyFaults([{ role: "holder", reason: "HOLDER_KEY_ABSENT" }], "ACCEPT", "A9"), "5b");
  assert.equal(classifyFaults([{ role: "issuer", reason: "KEY_ABSENT" }], "ACCEPT", "A9"), "5b");
  assert.equal(classifyFaults(["garbage"], "ACCEPT", "A9"), "5b");
  assert.equal(classifyFaults([{ role: "holder", reason: "KEY_ABSENT" }], "ERROR", "A9"), "5a");
});
test("SR-10 an adapter that accepts everything fails the controls: CONTROL-FAILED, no corpus case graded", () => {
  const r = selfRun({ corpusId: "BBP-SDJWT-CORPUS-v2.3", adapter: `"${process.execPath}" "${FIX}" accept-all`, declaration: DECL, rawDir: null });
  assert.equal(r.status, "CONTROL-FAILED"); assert.equal(r.counts, null); assert.equal(r.cases.length, 0);
  const r2 = selfRun({ corpusId: "BBP-SDJWT-CORPUS-v2.3", adapter: `"${process.execPath}" "${FIX}" reject-all-library`, declaration: DECL, rawDir: null });
  assert.equal(r2.status, "CONTROL-FAILED"); assert.equal(r2.cases.length, 0);
});
test("SR-11 refusals: unknown corpus, corpus without a grading map, a declared check the map does not define, a bad declaration", () => {
  const run = (corpusId: string, declaration: unknown) => () => selfRun({ corpusId, adapter: `"${process.execPath}" "${FIX}" accept-all`, declaration, rawDir: null });
  assert.throws(run("BBP-NO-SUCH-CORPUS", DECL), (e: unknown) => e instanceof SelfRunRefusal && e.code === "UNKNOWN_CORPUS");
  assert.throws(run("BBP-TSL-JWT-CORPUS-v1", DECL), (e: unknown) => e instanceof SelfRunRefusal && e.code === "NO_GRADING_MAP");
  assert.throws(run("BBP-SDJWT-CORPUS-v2.3", { ...DECL, availableChecks: ["EVERYTHING"] }), (e: unknown) => e instanceof SelfRunRefusal && e.code === "BAD_DECLARATION");
  assert.throws(() => parseDeclaration({ ...DECL, capabilities: ["TELEPATHY"] }), (e: unknown) => e instanceof SelfRunRefusal && e.code === "BAD_DECLARATION");
  assert.throws(() => parseDeclaration({ ...DECL, schema: "other" }), (e: unknown) => e instanceof SelfRunRefusal);
  assert.throws(() => splitCommand("   "), (e: unknown) => e instanceof SelfRunRefusal);
});
test("SR-12 a tampered corpus input refuses the run; a tampered grading map refuses the run", () => {
  const croot = mkdtempSync(join(tmpdir(), "bb-sr-corpus-"));
  cpSync(V23, join(croot, "sdjwt-v2.3"), { recursive: true });
  const f = join(croot, "sdjwt-v2.3", "inputs", "CF2-D01.txt");
  writeFileSync(f, `${readFileSync(f, "utf8")}x`);
  assert.throws(() => selfRun({ corpusId: "BBP-SDJWT-CORPUS-v2.3", adapter: `"${process.execPath}" "${FIX}" accept-all`, declaration: DECL, rawDir: null, corpusRoot: croot }), (e: unknown) => e instanceof Error && e.name === "CorpusIntegrityError");
  const groot = mkdtempSync(join(tmpdir(), "bb-sr-grading-"));
  cpSync(GRADING_ROOT, groot, { recursive: true });
  const m = join(groot, "LF2-CASE-CHECKS-v2.json");
  const before = readFileSync(m, "utf8");
  writeFileSync(m, `${before}\n`);
  assert.notEqual(readFileSync(m, "utf8"), before);
  assert.throws(() => selfRun({ corpusId: "BBP-SDJWT-CORPUS-v2.3", adapter: `"${process.execPath}" "${FIX}" accept-all`, declaration: DECL, rawDir: null, gradingRoot: groot }), (e: unknown) => e instanceof SelfRunRefusal && e.code === "GRADING_MAP_TAMPERED");
});
test("SR-13 the report and receipt are labelled SELF-RUN; the receipt verifies under the user's TEST key", () => {
  const r = selfRun({ corpusId: "BBP-SDJWT-CORPUS-v2.3", adapter: `"${process.execPath}" "${FIX}" accept-all`, declaration: DECL, rawDir: null, now: "2026-12-03T00:00:00Z" });
  assert.equal(r.label, SELF_RUN_LABEL);
  assert.ok(reportTable(r).startsWith(SELF_RUN_LABEL));
  const { privateKey } = generateKeyPairSync("ed25519");
  const { cose, publicKeyHex } = signReport(r, privateKey);
  const [prot, , payload, sig] = decode(cose) as [Uint8Array, unknown, Uint8Array, Uint8Array];
  assert.ok(new TextDecoder().decode(payload).includes(SELF_RUN_LABEL));
  const pub = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(publicKeyHex, "hex")]), format: "der", type: "spki" });
  assert.ok(edVerify(null, Buffer.from(buildSigStructure(prot, payload)), pub, Buffer.from(sig)));
  assert.equal(createHash("sha256").update(payload).digest("hex").length, 64);
});
const jsInstalled = existsSync(join(KIT, "configs/sd-jwt-js/js/node_modules/@sd-jwt/core/dist/index.mjs"));
test("SR-14 E1 (sd-jwt-js): the reference adapter through the runner reproduces the corrected published outcome of every v2.3 case", { skip: jsInstalled ? false : "run npm run kit:install first" }, () => {
  const decl = JSON.parse(readFileSync(join(KIT, "declarations/sd-jwt-js.json"), "utf8")) as unknown;
  const r = selfRun({ corpusId: "BBP-SDJWT-CORPUS-v2.3", adapter: `"${process.execPath}" "${join(KIT, "configs/sd-jwt-js/js/sd-jwt-js-adapter.mjs")}"`, declaration: decl, rawDir: null });
  const corr = JSON.parse(readFileSync(join(KIT, "../../items/launch/results/lf2/CORRECTED-SUMMARY.json"), "utf8")) as { runs: Record<string, { cases: { caseId: string; recordedObserved: string; correctedObserved?: string | null }[] }> };
  const want = new Map((corr.runs["sd-jwt-js-v2.3"]?.cases ?? []).map((k) => [k.caseId, k.correctedObserved ?? k.recordedObserved]));
  assert.equal(r.controls.every((c) => c.ok), true);
  assert.equal(r.cases.length, 12);
  for (const c of r.cases) assert.equal(c.observed, want.get(c.caseId), c.caseId);
});
