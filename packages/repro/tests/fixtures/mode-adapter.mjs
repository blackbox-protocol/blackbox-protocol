// Test fixture (v1.0.1 registration E2): an adapter that misbehaves in a chosen way. NOT a reference adapter.
// usage: node mode-adapter.mjs <mode> <corpusDir> <corpusId> <caseId> <inputRel>
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
const [mode, corpusDir, corpusId, caseId, inputRel] = process.argv.slice(2);
const bytes = readFileSync(join(corpusDir, inputRel));
const inputSha256 = createHash("sha256").update(bytes).digest("hex");
const base = { schema: "bb-eu-adapter-result-2", adapterId: "fixture", library: { name: "fixture-lib", version: "1.0.0" }, corpusId, caseId, inputSha256, callbackFaults: [], configuration: { passed: { fixture: true } } };
const out = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
switch (mode) {
  case "accept-all": out({ ...base, verdict: "ACCEPT", rejection: null }); break;
  case "reject-all-library": out({ ...base, verdict: "REJECT", rejection: { errorClass: "LibError", origin: "library" } }); break;
  case "reject-no-origin": out({ ...base, verdict: "REJECT", rejection: { errorClass: "LibError" } }); break;
  case "reject-adapter-origin": out({ ...base, verdict: "REJECT", rejection: { errorClass: "TypeError", origin: "adapter" } }); break;
  case "wrong-sha": out({ ...base, inputSha256: "0".repeat(64), verdict: "ACCEPT", rejection: null }); break;
  case "wrong-case": out({ ...base, caseId: "SOME-OTHER-CASE", verdict: "ACCEPT", rejection: null }); break;
  case "wrong-version": out({ ...base, library: { name: "fixture-lib", version: "9.9.9" }, verdict: "ACCEPT", rejection: null }); break;
  case "crash": process.stderr.write("boom\n"); process.exit(1); break;
  case "garbage": process.stdout.write("this is not json\n"); break;
  case "two-lines": out({ ...base, verdict: "ACCEPT", rejection: null }); out({ ...base, verdict: "ACCEPT", rejection: null }); break;
  case "silent": break;
  case "verdict-maybe": out({ ...base, verdict: "MAYBE", rejection: null }); break;
  case "accept-with-rejection": out({ ...base, verdict: "ACCEPT", rejection: { errorClass: "X", origin: "library" } }); break;
  case "hang": setTimeout(() => out({ ...base, verdict: "ACCEPT", rejection: null }), 60_000); break;
  case "fault-issuer": out({ ...base, verdict: "ACCEPT", rejection: null, callbackFaults: [{ role: "issuer", reason: "KEY_LOAD_FAILED" }] }); break;
  case "no-faults-array": { const { callbackFaults, ...rest } = base; void callbackFaults; out({ ...rest, verdict: "ACCEPT", rejection: null }); break; }
  case "config-varies": out({ ...base, configuration: { passed: { n: caseId } }, verdict: "ACCEPT", rejection: null }); break;
  default: process.exit(9);
}
