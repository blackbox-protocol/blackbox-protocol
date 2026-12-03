// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Reproduction-kit controls RK-0..RK-7 (RK-5..RK-7: items/launch/ci14/B12-FIX-REGISTRATION.md) (items/launch/B5-REGISTRATION.md). They need the three adapters
// installed from their lockfiles (npm run kit:install); a missing install FAILS RK-0 loudly instead of skipping anything.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defaultPython, NOTICE, RUNS, runReproduction } from "../src/native-runner.ts";
import { buildNativeOutcomes } from "../scripts/native-outcomes.ts";
import { checkFrozenCorpusWithWithheld, readWithheldList } from "../../verify/src/corpus.ts";

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("RK-0 the three reference adapters are installed from their lockfiles (otherwise: run `npm run kit:install`)", () => {
  const missing = [join(KIT, "configs/sd-jwt-js/js/node_modules/@sd-jwt/core"), join(KIT, "configs/auth0-mdl/js/node_modules/@auth0/mdl")].filter((p) => !existsSync(p));
  assert.deepEqual(missing, [], "run `npm run kit:install` in packages/repro first");
  const py = spawnSync(defaultPython(), ["-I", "-c", "import sd_jwt, importlib.metadata as m; print(m.version('sd-jwt'))"], { encoding: "utf8" });
  assert.equal(py.stdout.trim(), "0.10.4", `python-sd-jwt not installed for ${defaultPython()}: ${py.stderr}`);
});

test("RK-1 NATIVE-OUTCOMES.json equals its regeneration from the published run folders", () => {
  assert.equal(readFileSync(join(KIT, "NATIVE-OUTCOMES.json"), "utf8"), JSON.stringify(buildNativeOutcomes(), null, 2) + "\n");
});

test("RK-2 a tampered frozen corpus input refuses the reproduction before any adapter runs", () => {
  const corpora = join(mkdtempSync(join(tmpdir(), "rk2-")), "corpus");
  cpSync(resolve(KIT, "../referee/corpus/sdjwt-v2.3"), join(corpora, "sdjwt-v2.3"), { recursive: true });
  const inputs = join(corpora, "sdjwt-v2.3", "inputs"); const f = join(inputs, readdirSync(inputs)[0] as string);
  const b = readFileSync(f); b[0] = (b[0] as number) ^ 1; writeFileSync(f, b);
  assert.throws(() => runReproduction("sd-jwt-js-v2.3", defaultPython(), join(KIT, "results"), corpora));
});

test("RK-3 a registered control that does not reproduce ABORTS the run: CONTROL-FAILED and no corpus case is run", () => {
  const results = join(mkdtempSync(join(tmpdir(), "rk3-")), "results");
  cpSync(join(KIT, "results", "sd-jwt-js-v2.3"), join(results, "sd-jwt-js-v2.3"), { recursive: true });
  const ctl = join(results, "sd-jwt-js-v2.3", "controls", "CTRL-GOOD.stdout");
  const line = JSON.parse(readFileSync(ctl, "utf8").trim()) as Record<string, unknown>; line["verdict"] = "REJECT"; line["rejection"] = { errorClass: "Planted" };
  writeFileSync(ctl, JSON.stringify(line) + "\n");
  const r = runReproduction("sd-jwt-js-v2.3", defaultPython(), results);
  assert.equal(r.status, "CONTROL-FAILED");
  assert.equal(r.rows.length, 0);
});

test("RK-4 every reference run reproduces with ZERO native discrepancies, and the printed output carries no score, fraction or total", () => {
  const disc: string[] = [];
  // Registration 5 note 1 (Chair, 1 Dec): where a run's corpus has listed withheld artifacts (public tree), the reproduction must REFUSE;
  // where nothing is withheld (every file present), the run must reproduce exactly as before.
  const corporaRoot = resolve(KIT, "../referee/corpus");
  const withheldRuns = Object.keys(RUNS).filter((run) => checkFrozenCorpusWithWithheld(join(corporaRoot, RUNS[run]!.corpus.dir), RUNS[run]!.corpus.dir, readWithheldList(corporaRoot)).status === "WITHHELD");
  for (const run of withheldRuns) assert.throws(() => runReproduction(run), /missing:/, `${run} must refuse while its corpus artifacts are withheld`);
  for (const run of Object.keys(RUNS).filter((x) => !withheldRuns.includes(x))) {
    const r = runReproduction(run);
    assert.equal(r.status, "DONE", `${run}: ${JSON.stringify(r.controls)}`);
    for (const x of r.rows) if (x.discrepancy) disc.push(`${run}/${x.caseId}: native ${x.native} vs published ${x.publishedNative}`);
  }
  assert.deepEqual(disc, []);
  const out = spawnSync(process.execPath, [resolve(KIT, "../../node_modules/tsx/dist/cli.mjs"), join(KIT, "src/native-runner.ts"), "--run", "auth0-mdl-run-2"], { encoding: "utf8" });
  if (withheldRuns.includes("auth0-mdl-run-2")) { assert.notEqual(out.status, 0, "auth0-mdl-run-2 must refuse while its corpus artifacts are withheld"); return; }
  assert.equal(out.status, 0, out.stderr);
  assert.ok(out.stdout.includes(NOTICE));
  assert.doesNotMatch(out.stdout, /\b\d+\s*\/\s*\d+\b|%|\bscore\b|\btotal\b/i);
});

// B12 fix (items/launch/ci14/B12-FIX-REGISTRATION.md): RK-5, the fail-closed check of the receipt-pinned Python file.
test("RK-5 the receipt-pinned sd_jwt/verifier.py check: both receipts pin the same file; a changed, wrong-hash or missing file is REFUSED", async () => {
  const { receiptPin, checkPythonPin } = await import("../scripts/python-pin.mjs");
  const pin = receiptPin();
  assert.equal(pin.sha256, "519605f659dac45dbda9269eebddc085f82ee9ad32d4263a1cb5ca5ccbff3cff");
  const fake = (bytes: Buffer | null, posix = true): string => {
    const v = mkdtempSync(join(tmpdir(), "rk5-venv-"));
    const dir = posix ? join(v, "lib", "python3.13", "site-packages", "sd_jwt") : join(v, "Lib", "site-packages", "sd_jwt");
    if (bytes !== null) { require_mkdir(dir); writeFileSync(join(dir, "verifier.py"), bytes); }
    return v;
  };
  const changed = Buffer.alloc(pin.byteLength, 0x61); // right length, wrong content
  const r1 = checkPythonPin(fake(changed));
  assert.equal(r1.ok, false, "a file of the right length but the wrong hash must be refused");
  const r2 = checkPythonPin(fake(Buffer.concat([changed, Buffer.from("x")]), false));
  assert.equal(r2.ok, false, "a changed file (Windows layout) must be refused");
  const r3 = checkPythonPin(fake(null));
  assert.equal(r3.ok, false, "a venv without verifier.py must be refused");
  assert.equal(r3.found, null);
  // the installed file (RK-0 requires the install) matches, and a copy with ONE changed byte is refused
  const { findVerifierPy } = await import("../scripts/python-pin.mjs");
  const kitVenv = join(KIT, "configs", "python-sd-jwt", "py", "venv");
  const real = findVerifierPy(kitVenv);
  assert.ok(real !== null, "the Python adapter venv is not installed (run `npm run kit:install`)");
  assert.equal(checkPythonPin(kitVenv).ok, true, "the installed verifier.py must equal the receipt pin");
  const flipped = Buffer.from(readFileSync(real as string)); flipped[0] = (flipped[0] as number) ^ 0x01;
  assert.equal(checkPythonPin(fake(flipped)).ok, false, "one changed byte must be refused");
});
function require_mkdir(d: string): void { mkdirSync(d, { recursive: true }); }

// B12 fix, Amendment A1 (45): RK-6 and RK-7.
test("RK-6 the hashed install lock names exactly the receipt-pinned packages and versions, every entry hash-pinned; the receipt-pinned lock is untouched", async () => {
  const { pinnedVersions, hashedLockEntries } = await import("../scripts/python-pin.mjs");
  const lock = join(KIT, "configs", "python-sd-jwt", "py", "requirements.lock");
  assert.equal(createHash("sha256").update(readFileSync(lock)).digest("hex"), "ac50efeaf99480d25d1bb4c5f84feb92aae9a157d3a863a6b312c09fc04d0553", "requirements.lock is receipt-pinned and must not change");
  const pins = pinnedVersions();
  const entries = hashedLockEntries();
  assert.deepEqual(Object.fromEntries(entries.map((e: { name: string; version: string }) => [e.name, e.version])), pins);
  for (const e of entries as { name: string; hashes: string[] }[]) assert.ok(e.hashes.length > 0, `${e.name} carries no --hash`);
});

test("RK-7 the version-equality assertion refuses a different or missing installed version", async () => {
  const { pinnedVersions, compareVersions } = await import("../scripts/python-pin.mjs");
  const pins = pinnedVersions();
  assert.deepEqual(compareVersions({ ...pins }), []);
  assert.equal(compareVersions({ ...pins, "sd-jwt": "0.10.5" }).length, 1, "a different version must be refused");
  const missing = { ...pins }; delete (missing as Record<string, string>)["cffi"];
  assert.equal(compareVersions(missing).length, 1, "a missing package must be refused");
});
