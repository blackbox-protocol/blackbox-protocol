// SPDX-License-Identifier: Apache-2.0
// Clean-machine checker for the SD-JWT example. Reads the captured recheck outputs
// and exit codes produced on THIS runner, parses the meaningful tokens, and asserts
// them against the expected values from the staged example (OS-aware). Exits non-zero
// on ANY mismatch so the CI job goes red. It does NOT rewrite expectations to match
// actuals — a failure is reported, never hidden.
//
// Usage: node verify-clean-run.mjs <capturesDir> <publicCloneDir> <osName>
//   osName: "Linux" | "Windows" (from runner.os)
import { readFileSync } from "node:fs";
import { join } from "node:path";

const [capturesDir, cloneDir, osName] = process.argv.slice(2);
if (!capturesDir || !cloneDir || !osName) {
  console.error("usage: node verify-clean-run.mjs <capturesDir> <publicCloneDir> <osName>");
  process.exit(2);
}

const read = (p) => readFileSync(p, "utf8");
const readOpt = (p) => { try { return readFileSync(p, "utf8"); } catch { return ""; } };
const exitCodeOf = (name) => {
  const t = readOpt(join(capturesDir, name)).trim();
  const m = t.match(/-?\d+/);
  return m ? Number(m[0]) : NaN;
};
const countsOf = (name) => {
  const t = readOpt(join(capturesDir, name));
  const m = t.match(/(\d+)\s+PASS,\s+(\d+)\s+INCOMPLETE,\s+(\d+)\s+FAIL/);
  return m ? { pass: +m[1], incomplete: +m[2], fail: +m[3] } : null;
};
// status of the single receipt row for a given run path fragment
const rowStatusOf = (name, pathFrag) => {
  const t = readOpt(join(capturesDir, name));
  for (const line of t.split(/\r?\n/)) {
    if (line.includes(pathFrag) && line.includes("|")) {
      const m = line.match(/\|\s*(PASS|INCOMPLETE|FAIL)\s*\|/);
      if (m) return m[1];
    }
  }
  return null;
};
// true iff the captured output names ALL the given substrings (used for the tamper reason)
const outputNames = (name, ...needles) => {
  const t = readOpt(join(capturesDir, name));
  return needles.every((n) => t.includes(n));
};

// ---- expected values (from the staged example; COUNTS.md) ----
const isPosix = /linux/i.test(osName) || /mac|darwin/i.test(osName);
// Linux and macOS use a POSIX venv layout (py/venv/lib/python3.13/site-packages/...),
// so the two python-sd-jwt receipts (c1aae610..., bac92e7c...) match 3/3 components in
// addition to the two JS receipts => 8 PASS. Windows installs the venv at Lib\site-packages
// (no python3.13 dir), so those receipts' recorded POSIX path is not on host (2/3) and they
// stay INCOMPLETE => 4 PASS. Checked here against the staged example's expected counts (COUNTS.md) for all three OSes.
const expectedAfterKit = isPosix
  ? { pass: 8, incomplete: 26, fail: 0 }
  : { pass: 4, incomplete: 30, fail: 0 };

const results = [];
const check = (label, actual, expected) => {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  results.push({ label, expected, actual, ok });
  return ok;
};

// 1) published-files-only single-folder recheck -> INCOMPLETE, exit 3
check("published-only single: exit", exitCodeOf("published-only.exit"), 3);
check("published-only single: status", rowStatusOf("published-only.out", "sd-jwt-js-v2.3"), "INCOMPLETE");

// 2) baseline full recheck -> 0/34/0, exit 3
check("baseline full: counts", countsOf("baseline.out"), { pass: 0, incomplete: 34, fail: 0 });
check("baseline full: exit", exitCodeOf("baseline.exit"), 3);

// 3) kit:install -> exit 0
check("kit:install: exit", exitCodeOf("kitinstall.exit"), 0);

// 4) after-kit single-folder recheck -> PASS, exit 0
check("after-kit single: status", rowStatusOf("after-single.out", "sd-jwt-js-v2.3"), "PASS");
check("after-kit single: exit", exitCodeOf("after-single.exit"), 0);

// 5) after-kit full recheck -> OS-aware counts, exit 3
check("after-kit full: counts", countsOf("after-full.out"), expectedAfterKit);
check("after-kit full: exit", exitCodeOf("after-full.exit"), 3);

// 6) tamper (change case CF2-K01's recorded value in a COPY of evidence.json; see EXAMPLE-README section 3) -> FAIL, exit 1
check("tamper: status", rowStatusOf("tamper.out", "sd-jwt-js-v2.3"), "FAIL");
check("tamper: exit", exitCodeOf("tamper.exit"), 1);
// 6b) tamper must FAIL for the NAMED reason: the plan hash no longer matches the receipt's pin
check("tamper: named reason (plan hash / does not match pin)", outputNames("tamper.out", "plan hash", "does not match pin"), true);

// 6c) whitespace control: a whitespace-only change is invisible to the recheck BY DESIGN -> PASS, exit 0
//     (recheck compares canonical recorded content, not raw bytes; the export hash covers the bytes)
check("whitespace control: status", rowStatusOf("whitespace.out", "sd-jwt-js-v2.3"), "PASS");
check("whitespace control: exit", exitCodeOf("whitespace.exit"), 0);

// 7) the two cases, read from the published files in the clone
const exp = JSON.parse(read(join(cloneDir, "packages/referee/corpus/sdjwt-v2.3/EXPECTATIONS.json")));
const sum = JSON.parse(read(join(cloneDir, "packages/repro/results/sd-jwt-js-v2.3/summary.json")));
const findExpected = (id) => {
  const arr = Array.isArray(exp) ? exp : (exp.cases || exp.expectations || Object.values(exp).find(Array.isArray) || []);
  const c = arr.find((x) => (x.id || x.caseId || x.case) === id);
  return c ? (c.expected || c.expectation || c.verdict) : null;
};
const findObserved = (id) => {
  const arr = sum.cases || sum.perCase || sum.results || [];
  const c = (Array.isArray(arr) ? arr : Object.values(arr)).find((x) => (x.id || x.caseId || x.case) === id);
  return c ? (c.observed || c.observedOutcome || c.outcome) : null;
};
check("case CF2-K01: expected", findExpected("CF2-K01"), "REJECT");
check("case CF2-K01: observed", findObserved("CF2-K01"), "REJECT");
check("case CF2-D05: expected", findExpected("CF2-D05"), "ACCEPT");
check("case CF2-D05: observed", findObserved("CF2-D05"), "ACCEPT");

// ---- report ----
console.log(`\n=== SD-JWT example clean-machine checks (${osName}) ===`);
let failed = 0;
for (const r of results) {
  const tag = r.ok ? "OK  " : "FAIL";
  if (!r.ok) failed++;
  console.log(`[${tag}] ${r.label}\n        expected=${JSON.stringify(r.expected)} actual=${JSON.stringify(r.actual)}`);
}
console.log(`\n${results.length - failed}/${results.length} checks matched expected.`);
if (failed > 0) {
  console.error(`\n${failed} MISMATCH(ES) — reported honestly, not hidden. Job fails.`);
  process.exit(1);
}
console.log("All checks matched the staged expectations.");
