// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Acceptance E1 (items/launch/V1.0.1-REGISTRATION.md section 6): the self-run runner, with the shipped
// reference declarations, must reproduce the published graded outcome of every case of the four public SD-JWT runs, read from each
// run's signed evidence. Prints one row per case and exits 0 only if every case matches; any difference exits 4 (no rule is adjusted).
// usage: tsx scripts/self-run-parity.ts [--python <exe>] [--out <json>]
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { selfRun } from "../src/self-run.ts";
import { defaultPython } from "../src/native-runner.ts";

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const a = process.argv.slice(2);
const flag = (n: string): string | undefined => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : undefined; };
const python = flag("--python") ?? defaultPython();
const q = (p: string): string => `"${p}"`;
const RUNS: { run: string; corpusId: string; adapter: string; declaration: string }[] = [
  { run: "sd-jwt-js-v2.1", corpusId: "BBP-SDJWT-CORPUS-v2.1", adapter: `${q(process.execPath)} ${q(join(KIT, "configs/sd-jwt-js/js/sd-jwt-js-adapter.mjs"))}`, declaration: "declarations/sd-jwt-js.json" },
  { run: "sd-jwt-js-v2.3", corpusId: "BBP-SDJWT-CORPUS-v2.3", adapter: `${q(process.execPath)} ${q(join(KIT, "configs/sd-jwt-js/js/sd-jwt-js-adapter.mjs"))}`, declaration: "declarations/sd-jwt-js.json" },
  { run: "python-sd-jwt-v2.1", corpusId: "BBP-SDJWT-CORPUS-v2.1", adapter: `${q(python)} -I ${q(join(KIT, "configs/python-sd-jwt/adapters/python-sd-jwt-adapter.py"))}`, declaration: "declarations/python-sd-jwt.json" },
  { run: "python-sd-jwt-v2.3", corpusId: "BBP-SDJWT-CORPUS-v2.3", adapter: `${q(python)} -I ${q(join(KIT, "configs/python-sd-jwt/adapters/python-sd-jwt-adapter.py"))}`, declaration: "declarations/python-sd-jwt.json" },
];
// The published graded outcome = the signed observation, as corrected by the ratified LF2 results amendments 1-4
// (items/launch/results/lf2/CORRECTED-SUMMARY.json; the register 2 source). Both are read; the corrected one is compared.
const CORRECTED = JSON.parse(readFileSync(join(KIT, "../../items/launch/results/lf2/CORRECTED-SUMMARY.json"), "utf8")) as { runs: Record<string, { cases: { caseId: string; recordedObserved: string; correctedObserved?: string | null }[] }> };
const only = flag("--only");
const rows: { run: string; caseId: string; signed: string; published: string; selfRun: string; same: boolean }[] = [];
const controls: { run: string; status: string; controls: string }[] = [];
for (const r of RUNS.filter((x) => only === undefined || x.run.startsWith(only))) {
  const ev = JSON.parse(readFileSync(join(KIT, "results", r.run, "evidence.json"), "utf8")) as { recorderOutput: { observations: { testId: string; observed: string }[] } };
  const signed = new Map(ev.recorderOutput.observations.map((o) => [o.testId, o.observed]));
  const corr = CORRECTED.runs[r.run];
  if (corr === undefined) throw new Error(`no corrected summary for ${r.run}`);
  for (const k of corr.cases) if (signed.get(k.caseId) !== k.recordedObserved) throw new Error(`${r.run} ${k.caseId}: corrected summary's recorded value differs from the signed evidence`);
  const published = new Map(corr.cases.map((k) => [k.caseId, k.correctedObserved ?? k.recordedObserved]));
  const rep = selfRun({ corpusId: r.corpusId, adapter: r.adapter, declaration: JSON.parse(readFileSync(join(KIT, r.declaration), "utf8")) as unknown, rawDir: null });
  controls.push({ run: r.run, status: rep.status, controls: rep.controls.map((c) => `${c.id}:${c.want}/${c.got}`).join(" ") });
  // the receipt records DELEGATED_TO_CALLER as NOT_SUPPORTED (R3); compare in the receipt's vocabulary
  const mine = new Map(rep.cases.map((c) => [c.caseId, c.observed === "DELEGATED_TO_CALLER" ? "NOT_SUPPORTED" : c.observed]));
  for (const id of new Set([...published.keys(), ...mine.keys()])) {
    const p = published.get(id) ?? "(absent)", s = mine.get(id) ?? "(absent)";
    rows.push({ run: r.run, caseId: id, signed: signed.get(id) ?? "(absent)", published: p, selfRun: s, same: p === s });
  }
}
const tally = (k: "published" | "selfRun"): Record<string, number> => rows.reduce<Record<string, number>>((t, x) => { const v = x[k] === "ACCEPT" || x[k] === "REJECT" ? "graded" : x[k]; t[v] = (t[v] ?? 0) + 1; return t; }, {});
const result = { cases: rows.length, allSame: rows.every((x) => x.same), published: tally("published"), selfRun: tally("selfRun"), controls, rows };
for (const c of controls) console.log(`${c.run}: ${c.status}  ${c.controls}`);
for (const x of rows) console.log(`${x.same ? "same" : "DIFF"} ${x.run} ${x.caseId} published=${x.published} self-run=${x.selfRun}`);
console.log(`\n${String(rows.length)} cases; published ${JSON.stringify(result.published)}; self-run ${JSON.stringify(result.selfRun)}; ${result.allSame ? "ALL SAME" : "DIFFERENCES"}`);
const out = flag("--out");
if (out !== undefined && !existsSync(resolve(out))) writeFileSync(resolve(out), `${JSON.stringify(result, null, 1)}\n`, { flag: "wx" });
process.exit(result.allSame ? 0 : 4);
