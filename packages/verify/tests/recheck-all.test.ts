// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Freeze 5 section C7 (items/launch/FREEZE-5-REGISTRATION.md): every recheck status and reason, on the
// published receipts (the same in the private tree and in the public export). Fixtures are copies in a temporary folder; nothing in the
// tree is changed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { corpusFreezeRoot, formatRootRecord, parseRootRecord, readWithheldList, sha256Hex } from "../src/corpus.ts";
import { checkChains, exitCode, formatRow, INCOMPLETE_REASONS, notEvaluatedCell, recheckRun, summaryLine, TABLE_HEADER } from "../src/recheck.ts";
import { notEvaluatedAxes } from "../src/receipt-verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "../../..");
const RES = join(REPO, "items/launch/results");
const CORPORA = join(REPO, "packages/referee/corpus");
const SDJS21 = join(REPO, "packages/repro/results/sd-jwt-js-v2.1");
const AUTH0 = join(REPO, "packages/repro/results/auth0-mdl-run-2");
const W1E = join(RES, "w1e-v1-am1/sd-jwt-js");
const DSS = join(RES, "dss-launch/run-1");
/** The published receipts of the EU stream, in counter order (counter 2 is withheld and never published). */
const EU = ["w1e-v1/sd-jwt-js-latest", "lf7-route-c/run-1", "dss-launch/run-1", "w1e-v1-am1/python-sd-jwt", "w1e-v1-am1/sd-jwt-js", "w1e-v1-am1/sd-jwt-js-latest"].map((r) => join(RES, r));
// Chair ruling GAP-AUDIT (2 Dec 2026): the exact WITHHELD_LINK wording (replaces the freeze-5 sentence; the assertion is unchanged).
const CHAIR_SENTENCE = "One receipt in the published execution sequence is withheld pending maintainer disclosure. Available chain links can be checked, but complete chain continuity cannot currently be established publicly. The withheld link establishes neither successful validation nor evidence tampering.";

const tmp = (p: string): string => mkdtempSync(join(tmpdir(), p));
const copyRun = (src: string): string => { const d = join(tmp("ra-run-"), "run"); cpSync(src, d, { recursive: true }); return d; };
const copyCorpora = (): string => { const d = join(tmp("ra-corpus-"), "corpus"); cpSync(CORPORA, d, { recursive: true }); return d; };

test("RA-1 PASS: a published LF2 receipt with its components and corpus present", () => {
  const r = recheckRun(SDJS21);
  assert.equal(r.status, "PASS", r.detail); assert.deepEqual(r.reasons, []);
});

test("RA-2 INCOMPLETE CORPUS_NOT_IN_RELEASE: a W1e receipt verifies (signature + bindings) but its corpus is not in this release", () => {
  const r = recheckRun(W1E);
  assert.equal(r.status, "INCOMPLETE", r.detail);
  assert.ok(r.reasons.includes("CORPUS_NOT_IN_RELEASE"), r.reasons.join(","));
  assert.match(r.detail, /signature \+ bindings verified; corpus not in this release/);
});

test("RA-3 INCOMPLETE CORPUS_ARTIFACTS_WITHHELD: the Auth0 receipt over a corpus whose listed artifacts are withheld", () => {
  const corpora = copyCorpora();
  const listed = [...readWithheldList(corpora).keys()].filter((k) => k.startsWith("mdoc-issuerauth-v1/"));
  assert.ok(listed.length > 0, "WITHHELD-ARTIFACTS.tsv lists no mdoc-issuerauth-v1 file");
  for (const k of listed) { const f = join(corpora, k); if (existsSync(f)) renameSync(f, join(corpora, "..", k.replace(/\//g, "_") + ".moved-out")); }
  const r = recheckRun(AUTH0, { corpora });
  assert.equal(r.status, "INCOMPLETE", r.detail);
  assert.ok(r.reasons.includes("CORPUS_ARTIFACTS_WITHHELD"), r.reasons.join(","));
  assert.match(r.detail, /corpus artifacts withheld/);
});

test("RA-4 INCOMPLETE COMPONENTS_NOT_ON_HOST: the adapter components are not on this host", () => {
  const r = recheckRun(SDJS21, { components: tmp("ra-nocomp-") });
  assert.equal(r.status, "INCOMPLETE", r.detail); assert.deepEqual(r.reasons, ["COMPONENTS_NOT_ON_HOST"]);
});

test("RA-5 FAIL: an issuer in no published trust bundle", () => {
  const r = recheckRun(SDJS21, { trustDirs: [tmp("ra-notrust-")] });
  assert.equal(r.status, "FAIL"); assert.match(r.detail, /in no published trust bundle/);
  const eu = recheckRun(DSS, { trustDirs: [tmp("ra-notrust-")] });
  assert.equal(eu.status, "FAIL"); assert.match(eu.detail, /in no published trust bundle/);
});

test("RA-6 FAIL: one flipped signature byte of an EU receipt (root-signed trust)", () => {
  const d = copyRun(DSS); const b = readFileSync(join(d, "receipt.cbor")); b[b.length - 1] = (b[b.length - 1] as number) ^ 0x01; writeFileSync(join(d, "receipt.cbor"), b);
  assert.equal(recheckRun(d).status, "FAIL");
});

test("RA-7 FAIL: one edited observation in an EU run's evidence.json", () => {
  const d = copyRun(DSS); const e = JSON.parse(readFileSync(join(d, "evidence.json"), "utf8")) as { recorderOutput: { observations: { observed: string }[] } };
  const o = e.recorderOutput.observations[0] as { observed: string }; o.observed = o.observed === "ACCEPT" ? "REJECT" : "ACCEPT";
  writeFileSync(join(d, "evidence.json"), JSON.stringify(e));
  assert.equal(recheckRun(d).status, "FAIL");
});

test("RA-8 FAIL: run-exit.json naming another receipt", () => {
  const d = copyRun(DSS); assert.ok(existsSync(join(d, "run-exit.json")), "the DSS run publishes run-exit.json");
  const x = JSON.parse(readFileSync(join(d, "run-exit.json"), "utf8")) as { receiptSha256: string };
  x.receiptSha256 = "0".repeat(64); writeFileSync(join(d, "run-exit.json"), JSON.stringify(x));
  const r = recheckRun(d); assert.equal(r.status, "FAIL"); assert.match(r.detail, /run-exit\.json does not name this receipt/);
});

test("RA-9 FAIL: the plan expectations differ from a (consistently re-rooted) corpus EXPECTATIONS", () => {
  const corpora = copyCorpora(); const dir = join(corpora, "sdjwt-v2.1");
  const plan = (JSON.parse(readFileSync(join(SDJS21, "evidence.json"), "utf8")) as { plan: { tests: { id: string }[] } }).plan.tests.map((t) => t.id);
  const ex = JSON.parse(readFileSync(join(dir, "EXPECTATIONS.json"), "utf8")) as { cases: { caseId: string; expected: string }[] };
  const c = ex.cases.find((k) => plan.includes(k.caseId)); assert.ok(c !== undefined);
  c.expected = c.expected === "ACCEPT" ? "REJECT" : "ACCEPT";
  const bytes = new TextEncoder().encode(JSON.stringify(ex, null, 2)); writeFileSync(join(dir, "EXPECTATIONS.json"), bytes);
  const rec = parseRootRecord(readFileSync(join(dir, "ROOT-SHA256.txt"), "utf8")); const es = sha256Hex(bytes);
  writeFileSync(join(dir, "ROOT-SHA256.txt"), formatRootRecord({ inputRoot: rec.inputRoot, expectationsSha256: es, freezeRoot: corpusFreezeRoot(rec.inputRoot, es) }));
  const r = recheckRun(SDJS21, { corpora });
  assert.equal(r.status, "FAIL"); assert.match(r.detail, /plan expectations differ from the frozen corpus/);
});

test("RA-10 chain: the published EU receipts link by prev_hash; exactly one withheld link, reported with the Chair's sentence", () => {
  const cs = checkChains(EU);
  assert.equal(cs.length, 1); const c = cs[0]!;
  assert.equal(c.streamId, "bb-referee-eu-runs-v1");
  assert.equal(c.status, "INCOMPLETE", c.detail); assert.deepEqual(c.reasons, ["WITHHELD_LINK"]);
  assert.equal(c.receipts, 6); assert.equal(c.withheldLinks, 1); assert.equal(c.linksVerified, 4);
  assert.ok(c.detail.includes(CHAIR_SENTENCE), c.detail);
});

test("RA-11 chain FAILs: a broken prev_hash, an unlisted gap, and a listed-withheld counter that is published", () => {
  // broken link: one byte of the DSS receipt's prev_hash (= the content hash of counter 3) flipped in a copy
  const d = copyRun(DSS); const b = readFileSync(join(d, "receipt.cbor"));
  const prev = checkChains([EU[1] as string]); assert.equal(prev.length, 1);
  const lf7 = readFileSync(join(EU[1] as string, "run-exit.json"), "utf8"); const content3 = Buffer.from((JSON.parse(lf7) as { receiptContentHash: string }).receiptContentHash, "hex");
  const at = b.indexOf(content3); assert.ok(at > 0, "prev_hash bytes found in the DSS receipt"); b[at] = (b[at] as number) ^ 0x01; writeFileSync(join(d, "receipt.cbor"), b);
  const broken = checkChains([EU[0] as string, EU[1] as string, d]);
  assert.equal(broken[0]?.status, "FAIL"); assert.match(broken[0]?.detail ?? "", /broken link: counter 4/);
  // unlisted gap: counter 3 left out
  const gap = checkChains(EU.filter((_, i) => i !== 1));
  assert.equal(gap[0]?.status, "FAIL"); assert.match(gap[0]?.detail ?? "", /counter\(s\) 3 missing and not listed as withheld/);
  // a withheld-links record that lists a published counter
  const trust = tmp("ra-links-"); mkdirSync(trust, { recursive: true });
  writeFileSync(join(trust, "x.withheld-links.json"), JSON.stringify({ schema: "bb-withheld-links-1", streamId: "bb-referee-eu-runs-v1", withheldCounters: ["2", "3"], statement: CHAIR_SENTENCE }));
  const listed = checkChains(EU, [trust]);
  assert.equal(listed[0]?.status, "FAIL"); assert.match(listed[0]?.detail ?? "", /counter 3 is listed as withheld but is published/);
});

test("RA-12 exit codes: FAIL 1; INCOMPLETE only with registered reasons (3), otherwise 1; PASS 0; nothing checked 1", () => {
  assert.deepEqual([...INCOMPLETE_REASONS], ["CORPUS_NOT_IN_RELEASE", "CORPUS_ARTIFACTS_WITHHELD", "COMPONENTS_NOT_ON_HOST", "WITHHELD_LINK"]);
  assert.equal(exitCode([]), 1);
  assert.equal(exitCode([{ status: "PASS", reasons: [] }]), 0);
  assert.equal(exitCode([{ status: "PASS", reasons: [] }, { status: "INCOMPLETE", reasons: ["CORPUS_NOT_IN_RELEASE"] }]), 3);
  assert.equal(exitCode([{ status: "INCOMPLETE", reasons: [] }]), 1);
  assert.equal(exitCode([{ status: "INCOMPLETE", reasons: ["SOMETHING_ELSE"] }]), 1);
  assert.equal(exitCode([{ status: "INCOMPLETE", reasons: ["WITHHELD_LINK"] }, { status: "FAIL", reasons: [] }]), 1);
});

// Freeze-6 candidate (command smoke test; items/launch/FREEZE-6-CANDIDATE-REGISTRATION.md, amendment 1): component roots are bound
// to the receipts that packages/repro/configs/PROVENANCE.json declares.
const KB1_JS = join(RES, "kb1/sd-jwt-js");
test("RA-14 a receipt that no kit config declares (KB1) is never judged against a kit config that shares its library files: INCOMPLETE, never FAIL", () => {
  const r = recheckRun(KB1_JS);
  assert.equal(r.status, "INCOMPLETE", r.detail);
  assert.deepEqual(r.reasons, ["COMPONENTS_NOT_ON_HOST"]);
});

test("RA-15 a declared kit receipt with an edited adapter in its declared config still FAILS", () => {
  const root = tmp("ra-prov-");
  const configs = join(root, "packages/repro/configs");
  cpSync(join(REPO, "packages/repro/configs"), configs, { recursive: true });
  cpSync(SDJS21, join(root, "packages/repro/results/sd-jwt-js-v2.1"), { recursive: true });
  assert.equal(recheckRun(SDJS21, { components: configs }).status, "PASS", "control: the unedited copy passes");
  const a = join(configs, "sd-jwt-js/js/sd-jwt-js-adapter.mjs"); writeFileSync(a, readFileSync(a, "utf8") + "\n// edited\n");
  const r = recheckRun(SDJS21, { components: configs });
  assert.equal(r.status, "FAIL", r.detail); assert.match(r.detail, /component hash differs from its pin/);
});

// Freeze-6 amendment 8 (Chair R-additions, batch 3 item 1b): the PROVENANCE fix tells genuinely INCOMPLETE evidence apart from INVALID
// evidence. Tampered receipts FAIL; nothing tampered is ever INCOMPLETE or PASS.
const flipAt = (d: string, at: (b: Buffer) => number): void => { const b = readFileSync(join(d, "receipt.cbor")); const i = at(b); b[i] = (b[i] as number) ^ 0x01; writeFileSync(join(d, "receipt.cbor"), b); };
test("RA-16 KB1 negative controls: untampered INCOMPLETE; a flipped signature byte, a changed payload byte and a swapped receipt each FAIL", async () => {
  const { parseEnvelope } = await import("@blackbox/core");
  const control = recheckRun(KB1_JS);
  assert.equal(control.status, "INCOMPLETE", control.detail);
  const sig = copyRun(KB1_JS); flipAt(sig, (b) => b.length - 1);
  assert.equal(recheckRun(sig).status, "FAIL", "one signature byte flipped");
  const pay = copyRun(KB1_JS);
  flipAt(pay, (b) => { const p = Buffer.from(parseEnvelope(new Uint8Array(b)).payload); const at = b.indexOf(p); assert.ok(at > 0 && p.length > 2, "payload located"); return at + Math.floor(p.length / 2); });
  assert.equal(recheckRun(pay).status, "FAIL", "one payload byte changed");
  const swap = copyRun(KB1_JS); cpSync(join(RES, "kb1/sd-jwt-js-latest/receipt.cbor"), join(swap, "receipt.cbor"));
  assert.equal(recheckRun(swap).status, "FAIL", "receipt swapped for another published receipt (its hash no longer matches the evidence)");
});

test("RA-17 every published receipt with one flipped signature byte FAILS (never INCOMPLETE, never PASS)", () => {
  const dirs: string[] = [];
  const walk = (d: string): void => { if (existsSync(join(d, "receipt.cbor"))) dirs.push(d); for (const e of readdirSync(d, { withFileTypes: true })) if (e.isDirectory() && e.name !== "raw" && e.name !== "node_modules") walk(join(d, e.name)); };
  walk(RES); walk(join(REPO, "packages/repro/results"));
  assert.ok(dirs.length >= 30, `found ${String(dirs.length)} published receipts`);
  const notFail = dirs.filter((d) => { const c = copyRun(d); flipAt(c, (b) => b.length - 1); return recheckRun(c).status !== "FAIL"; });
  assert.deepEqual(notFail, []);
});

// VERIFY-NOT-EVALUATED-1 (Owner ruling 10 Dec 2026, item 3): reporting only. The axes the core verifier did not evaluate are named next to
// the verdict; status, reasons and exit codes are unchanged.
test("RA-18 the recheck row names the not-evaluated axes next to the status (offline: replay and chain); status and reasons unchanged", () => {
  // host-independent inputs only (the private staging row runs without the kit's components): RA-4's and RA-2's receipts
  assert.equal(TABLE_HEADER, "run | status | not evaluated | reason");
  const a = recheckRun(SDJS21, { components: tmp("ra-ne-nocomp-") });
  assert.equal(a.status, "INCOMPLETE", a.detail); assert.deepEqual(a.reasons, ["COMPONENTS_NOT_ON_HOST"]);
  assert.deepEqual(a.notEvaluated, ["replay", "chain"]);
  const row = formatRow(a).split(" | ");
  assert.equal(row[1], "INCOMPLETE"); assert.equal(row[2], "replay,chain"); assert.match(row[3] ?? "", /^COMPONENTS_NOT_ON_HOST: /);
  const inc = recheckRun(W1E);
  assert.equal(inc.status, "INCOMPLETE"); assert.ok(inc.reasons.includes("CORPUS_NOT_IN_RELEASE")); assert.deepEqual(inc.notEvaluated, ["replay", "chain"]);
  const irow = formatRow(inc).split(" | ");
  assert.equal(irow[1], "INCOMPLETE"); assert.equal(irow[2], "replay,chain"); assert.ok((irow[3] ?? "").startsWith(`${inc.reasons.join(",")}: `));
  assert.equal(formatRow({ run: "x", status: "PASS", detail: "d", reasons: [], notEvaluated: ["replay", "chain"] }), "x | PASS | replay,chain | d");
  const s = summaryLine([a, inc]);
  assert.match(s, /^2 receipt\(s\) checked: 0 PASS, 2 INCOMPLETE, 0 FAIL; not evaluated: replay on 2, chain on 2 /);
  assert.equal(exitCode([a, inc]), 3, "exit code unchanged");
});
test("RA-19 negative controls: a FAIL before verification shows '-', evaluated axes are never named, and an all-evaluated result shows 'none'", () => {
  const f = recheckRun(SDJS21, { trustDirs: [tmp("ra-ne-notrust-")] });
  assert.equal(f.status, "FAIL"); assert.equal(f.notEvaluated, null); assert.equal(notEvaluatedCell(f), "-");
  assert.equal(formatRow(f).split(" | ")[2], "-");
  assert.deepEqual(notEvaluatedAxes({ replay: true, chain: "not_evaluated" }), ["chain"]);
  assert.deepEqual(notEvaluatedAxes({ replay: false, chain: true }), []);
  assert.deepEqual(notEvaluatedAxes({ replay: "not_evaluated", chain: false }), ["replay"]);
  assert.equal(notEvaluatedCell({ notEvaluated: [] }), "none");
  assert.match(summaryLine([{ ...f, notEvaluated: [] }]), /; not evaluated: none /);
  // a tampered receipt still FAILs whatever is reported (the column never changes a verdict)
  const d = copyRun(SDJS21); flipAt(d, (b) => b.length - 1);
  assert.equal(recheckRun(d).status, "FAIL");
});