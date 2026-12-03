// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Registration 5 (withheld-aware corpus check) and freeze 3 (items/launch/FREEZE-3-REGISTRATION.md):
// W1-W5 build their own small corpus inside each test, so they run the same in the private tree and in the public export (where real
// corpus artifacts may be withheld). W6 checks the real mdoc-issuerauth-v1 corpus as it is in the tree being tested.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkFrozenCorpusWithWithheld, computeCorpusManifest, corpusFreezeRoot, corpusManifestBytes, CorpusIntegrityError, formatRootRecord, readWithheldList, sha256Hex } from "../src/corpus.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIR = "synthetic-v1";
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
/** A corpora root holding one frozen synthetic corpus (two data files + EXPECTATIONS.json) and a withheld list naming data/b.txt. */
function synthetic(): { root: string; corpus: string } {
  const root = mkdtempSync(join(tmpdir(), "wh-")); const corpus = join(root, DIR);
  mkdirSync(join(corpus, "data"), { recursive: true });
  writeFileSync(join(corpus, "data/a.txt"), "alpha\n"); writeFileSync(join(corpus, "data/b.txt"), "bravo, withheld\n");
  const exp = enc(JSON.stringify({ cases: [{ caseId: "S-01", expected: "REJECT" }] }));
  writeFileSync(join(corpus, "EXPECTATIONS.json"), exp);
  const manifest = corpusManifestBytes(computeCorpusManifest(corpus));
  writeFileSync(join(corpus, "MANIFEST.tsv"), manifest);
  const inputRoot = sha256Hex(manifest), expectationsSha256 = sha256Hex(exp);
  writeFileSync(join(corpus, "ROOT-SHA256.txt"), formatRootRecord({ inputRoot, expectationsSha256, freezeRoot: corpusFreezeRoot(inputRoot, expectationsSha256) }));
  const b = enc("bravo, withheld\n");
  writeFileSync(join(root, "WITHHELD-ARTIFACTS.tsv"), `BBP-WITHHELD-ARTIFACTS v1\n${DIR}/data/b.txt\t${b.length}\t${sha256Hex(b)}\ttest\n`);
  return { root, corpus };
}
const moveOut = (s: { root: string; corpus: string }, rel: string): void => renameSync(join(s.corpus, rel), join(s.root, rel.replace(/\//g, "_") + ".moved-out"));
const run = (s: { root: string; corpus: string }) => checkFrozenCorpusWithWithheld(s.corpus, DIR, readWithheldList(s.root));
const errs = (f: () => unknown): string => { try { f(); return "NO ERROR"; } catch (e) { assert.ok(e instanceof CorpusIntegrityError, String(e)); return (e as Error).message; } };

test("W1 the listed withheld file missing: WITHHELD, with exactly that file", () => {
  const s = synthetic(); moveOut(s, "data/b.txt");
  const r = run(s);
  assert.equal(r.status, "WITHHELD"); assert.deepEqual([...r.withheld], ["data/b.txt"]); assert.ok(r.expectations !== null);
});
test("W2 an unlisted file missing: fails", () => {
  const s = synthetic(); moveOut(s, "data/a.txt");
  assert.match(errs(() => run(s)), /: missing:data\/a\.txt/);
});
test("W3 a listed file whose recorded digest is not the committed one: fails", () => {
  const s = synthetic(); moveOut(s, "data/b.txt");
  writeFileSync(join(s.root, "WITHHELD-ARTIFACTS.tsv"), `BBP-WITHHELD-ARTIFACTS v1\n${DIR}/data/b.txt\t16\t${"0".repeat(64)}\ttest\n`);
  assert.match(errs(() => run(s)), /: missing:data\/b\.txt/);
});
test("W4 a changed present file still fails", () => {
  const s = synthetic(); moveOut(s, "data/b.txt"); writeFileSync(join(s.corpus, "data/a.txt"), "alpha changed\n");
  assert.match(errs(() => run(s)), /: changed:data\/a\.txt/);
});
test("W5 nothing withheld (all files present): OK", () => {
  const r = run(synthetic());
  assert.equal(r.status, "OK"); assert.deepEqual(r.withheld, []);
});
test("W6 the real mdoc-issuerauth-v1 corpus in this tree: OK (every file present) or WITHHELD with exactly its listed files", () => {
  const corpora = resolve(HERE, "../../referee/corpus"); const dir = "mdoc-issuerauth-v1";
  const listed = [...readWithheldList(corpora).keys()].filter((k) => k.startsWith(`${dir}/`)).map((k) => k.slice(dir.length + 1)).sort();
  const r = checkFrozenCorpusWithWithheld(join(corpora, dir), dir, readWithheldList(corpora));
  if (r.status === "OK") assert.deepEqual(r.withheld, []);
  else { assert.equal(r.status, "WITHHELD"); assert.deepEqual([...r.withheld].sort(), listed); }
});
