// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Regenerates NATIVE-OUTCOMES.json from the published run folders (adapter-lines.json + the signed evidence):
// per case, the NATIVE adapter outcome (as the runner prints it) beside the GRADED outcome, with each run's ratification status. Published
// alongside the graded results; anyone can regenerate it and compare. usage: tsx scripts/native-outcomes.ts [--check]
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { nativeOf, RUNS } from "../src/native-runner.ts";

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
/** Ratification status as recorded in items/launch/RELEASE-READINESS.md (Black never assigns it). */
const STATUS: Record<string, string> = {
  "sd-jwt-js-v2.1": "RATIFIED (LF2, Chair + 45)", "sd-jwt-js-v2.3": "RATIFIED (LF2, Chair + 45)",
  "python-sd-jwt-v2.1": "RATIFIED (LF2, Chair + 45)", "python-sd-jwt-v2.3": "RATIFIED (LF2, Chair + 45)",
  "auth0-mdl-run-2": "NOT RATIFIED (LF8; awaiting the Chair)",
};
export function buildNativeOutcomes(): unknown {
  const runs = Object.entries(RUNS).map(([run, def]) => {
    const dir = join(KIT, "results", run);
    const lines = new Map((JSON.parse(readFileSync(join(dir, "adapter-lines.json"), "utf8")) as Record<string, unknown>[]).map((l) => [String(l["caseId"]), l]));
    const ev = JSON.parse(readFileSync(join(dir, "evidence.json"), "utf8")) as { recorderOutput: { observations: { testId: string; observed: string; detail?: string }[] } };
    return { run, config: def.config, corpusId: def.corpus.corpusId, status: STATUS[run], cases: ev.recorderOutput.observations.map((o) => {
      const l = lines.get(o.testId);
      const native = l !== undefined ? nativeOf(l) : /;rule=NORM-PROC-1\.2$/.test(o.detail ?? "") ? "ERROR(no adapter line)" : "(no native line)";
      return { caseId: o.testId, native, graded: o.observed };
    }) };
  });
  return { schema: "bb-native-outcomes-1", note: "native = the library's own outcome through the pinned adapter, as printed by src/native-runner.ts; graded = the signed result after the registered reporting rules. They are different reporting methods; no score is derived from either here.", runs };
}
if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const text = JSON.stringify(buildNativeOutcomes(), null, 2) + "\n";
  const file = join(KIT, "NATIVE-OUTCOMES.json");
  if (process.argv.includes("--check")) { const ok = readFileSync(file, "utf8") === text; console.log(ok ? "NATIVE-OUTCOMES.json matches its regeneration" : "NATIVE-OUTCOMES.json DIFFERS from its regeneration"); process.exit(ok ? 0 : 1); }
  writeFileSync(file, text); console.log(`wrote ${file}`);
}
