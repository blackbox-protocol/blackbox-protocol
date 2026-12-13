// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. PUBLIC single-library reproduction runner (Part B items 5, 6; registration items/launch/B5-REGISTRATION.md).
// Runs ONE reference configuration (sd-jwt-js | python-sd-jwt | auth0-mdl) through its pinned adapter over the cleared frozen corpus of one
// published run, and prints, per case, the NATIVE outcome next to the PUBLISHED native outcome and the PUBLISHED graded outcome.
// Rules (Owner item 6):
//   - registered controls run FIRST; any control mismatch ABORTS the run (exit 2) before a corpus case is touched;
//   - the frozen corpus is verified against its recorded input and freeze roots first (a tampered input refuses the run);
//   - NO score, fraction or total is printed; ACCEPT, REJECT, ERROR, NOT_SUPPORTED, NOT_EXECUTABLE are kept as such;
//   - an expected outcome is never printed as an actual result; a native outcome that differs from the published native outcome is a
//     DISCREPANCY: reported, exit 4, to be investigated (it is NOT by design).
// usage: tsx src/native-runner.ts --run <sd-jwt-js-v2.1|sd-jwt-js-v2.3|python-sd-jwt-v2.1|python-sd-jwt-v2.3|auth0-mdl-run-2> [--python <exe>]
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadFrozenCorpus, readWithheldList } from "../../verify/src/corpus.ts";

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CORPUS_ROOT = resolve(KIT, "../referee/corpus");
export const NOTICE = "Local raw observations and official graded results use different reporting methods (capability eligibility from the frozen mapping, pair credit, profile-policy separation, controls).";
interface CorpusDef { dir: string; corpusId: string; inputRoot: string; freezeRoot: string }
const SD21: CorpusDef = { dir: "sdjwt-v2.1", corpusId: "BBP-SDJWT-CORPUS-v2.1", inputRoot: "8322665418bd0afa1a8ce95c738401f2eb7102b67044a5924abc4f0ce38c0d54", freezeRoot: "d68216f7a8f4871f7cfb217c954f7baad65ccdf00a5e1b7e2d075f0ad6c034ec" };
const SD23: CorpusDef = { dir: "sdjwt-v2.3", corpusId: "BBP-SDJWT-CORPUS-v2.3", inputRoot: "2ad8be64d2f8360feba2dc89713f1191cc24997e0c461edc945d492b945e4048", freezeRoot: "3793ca4579d47f4e9bdfcd645830aa38d8b8115110e964973fe85ab415f245bd" };
const MD1: CorpusDef = { dir: "mdoc-issuerauth-v1", corpusId: "BBP-MDOC-ISSUERAUTH-CORPUS-v1", inputRoot: "b0693aef1cfcd5c8448681b867e6b6fe554f2b9d6723d3188a3e1211b134bd92", freezeRoot: "805177f2845b2e2c562a62fc0bdb494f5b5887977282cbf19e9761125ff18910" };
type Family = "sdjwt" | "mdoc";
interface RunDef { config: string; family: Family; corpus: CorpusDef; argv: (python: string) => (dir: string, corpusId: string, caseId: string, rel: string, frozen: boolean) => { exe: string; args: string[]; env: NodeJS.ProcessEnv } }
const cfg = (c: string, p: string): string => join(KIT, "configs", c, p);
const sdjs = (): RunDef["argv"] extends (p: string) => infer R ? R : never => (d, c, k, r) => ({ exe: process.execPath, args: [cfg("sd-jwt-js", "js/sd-jwt-js-adapter.mjs"), d, c, k, r], env: process.env });
const pysd = (python: string): ReturnType<RunDef["argv"]> => (d, c, k, r) => ({ exe: python, args: ["-I", cfg("python-sd-jwt", "adapters/python-sd-jwt-adapter.py"), d, c, k, r], env: process.env });
const FROZEN_NOW = "2026-06-01T00:00:00Z";
const auth0 = (): ReturnType<RunDef["argv"]> => (d, c, k, r, frozen) => ({ exe: process.execPath,
  args: [...(frozen ? ["--import", pathToFileURL(cfg("auth0-mdl", "js/freeze-date.mjs")).href] : []), cfg("auth0-mdl", "js/auth0-mdl-adapter.mjs"), d, c, k, r],
  env: { ...process.env, ...(frozen ? { BB_FROZEN_NOW: FROZEN_NOW } : {}) } });
export const RUNS: Record<string, RunDef> = {
  "sd-jwt-js-v2.1": { config: "sd-jwt-js", family: "sdjwt", corpus: SD21, argv: () => sdjs() },
  "sd-jwt-js-v2.3": { config: "sd-jwt-js", family: "sdjwt", corpus: SD23, argv: () => sdjs() },
  "python-sd-jwt-v2.1": { config: "python-sd-jwt", family: "sdjwt", corpus: SD21, argv: (p) => pysd(p) },
  "python-sd-jwt-v2.3": { config: "python-sd-jwt", family: "sdjwt", corpus: SD23, argv: (p) => pysd(p) },
  "auth0-mdl-run-2": { config: "auth0-mdl", family: "mdoc", corpus: MD1, argv: () => auth0() },
};

type Line = Record<string, unknown> | null;
/** One adapter call; returns its single JSON line or null (no line, several lines, bad JSON, nonzero exit). */
function call(def: RunDef, python: string, dir: string, corpusId: string, caseId: string, rel: string, frozen = true): Line {
  const c = def.argv(python)(dir, corpusId, caseId, rel, frozen);
  const p = spawnSync(c.exe, c.args, { timeout: 60_000, maxBuffer: 4 << 20, env: c.env });
  const ls = Buffer.from(p.stdout ?? new Uint8Array(0)).toString("utf8").trim().split(/\r?\n/).filter((x) => x !== "");
  if (p.error !== undefined || p.status !== 0 || ls.length !== 1) return null;
  try { return JSON.parse(ls[0] as string) as Record<string, unknown>; } catch { return null; }
}
/** The native outcome as printed: verdict, plus the rejection class / library check id, plus callback fault codes. */
export function nativeOf(o: Line): string {
  if (o === null) return "ERROR(no adapter line)";
  const rej = o["rejection"] as Record<string, unknown> | null;
  const faults = Array.isArray(o["callbackFaults"]) ? (o["callbackFaults"] as { reason?: unknown }[]).map((f) => String(f.reason)).sort() : [];
  const cls = rej === null || rej === undefined ? "" : `:${String(o["libraryCheckId"] ?? (rej["libraryCheckId"] as string | undefined) ?? rej["errorClass"])}`;
  return `${String(o["verdict"])}${cls}${faults.length > 0 ? ` faults=${faults.join("+")}` : ""}`;
}

// ---- controls (ported from the private runners: lf2-run.ts A2/A5/A7/A9; lf8-run.ts section 6) ----------------------------
function sdjwtControls(def: RunDef, python: string, runDir: string): { id: string; want: string; got: string; ok: boolean }[] {
  const published = JSON.parse(readFileSync(join(runDir, "controls.json"), "utf8")) as { id: string }[];
  const cdir = mkdtempSync(join(tmpdir(), "bb-repro-ctrl-")); mkdirSync(join(cdir, "inputs"));
  const b64u = (b: Uint8Array | string): string => Buffer.from(typeof b === "string" ? new TextEncoder().encode(b) : b).toString("base64url");
  const ref = 1767312000, cctx = { iss: "https://issuer.lf2-control.example", aud: "https://verifier.lf2-control.example", nonce: "lf2-control-nonce", referenceTimeUtc: "2026-01-02T00:00:00Z" };
  const iss = generateKeyPairSync("ed25519"), hold = generateKeyPairSync("ed25519"), ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jws = (h: unknown, pl: unknown, key: typeof iss.privateKey): string => { const hp = `${b64u(JSON.stringify(h))}.${b64u(JSON.stringify(pl))}`; return `${hp}.${b64u(new Uint8Array(nodeSign(null, Buffer.from(hp), key)))}`; };
  const d = b64u(`["lf2-control-salt-0001", "given_name", "Erika"]`);
  const dig = createHash("sha256").update(d, "ascii").digest("base64url");
  const mk = (cnf: unknown): string => {
    const ij = jws({ alg: "EdDSA", typ: "example+sd-jwt" }, { iss: cctx.iss, iat: ref - 86400, exp: ref + 86400 * 365, ...(cnf === undefined ? {} : { cnf }), _sd_alg: "sha-256", _sd: [dig] }, iss.privateKey);
    const px = `${ij}~${d}~`;
    return px + jws({ alg: "EdDSA", typ: "kb+jwt" }, { iat: ref - 60, aud: cctx.aud, nonce: cctx.nonce, sd_hash: createHash("sha256").update(px, "ascii").digest("base64url") }, hold.privateKey);
  };
  const good = mk({ jwk: hold.publicKey.export({ format: "jwk" }) });
  const [ij0] = good.split("~"); const [h0, p0, s0] = (ij0 as string).split("."); const sb = Buffer.from(s0 as string, "base64url"); sb[0] = (sb[0] as number) ^ 1;
  const tokens: Record<string, string> = {
    "CTRL-GOOD": good,
    "CTRL-BAD-PARSE": `${ij0}~${b64u("not a json array")}~${good.split("~").pop()}`,
    "CTRL-BAD-SIG": `${h0}.${p0}.${sb.toString("base64url")}~${good.split("~").slice(1).join("~")}`,
    "CTRL-ADAPTER-FAULT": mk({ jwk: { kty: "OKP", crv: "Ed25519", x: "AA" } }),
    "CTRL-KEY-OUTSIDE-PROFILE": mk({ jwk: ec.publicKey.export({ format: "jwk" }) }),
    "CTRL-KEY-ABSENT": mk(undefined),
    "CTRL-CNF-NON-JWK": mk({ kid: "holder-key-1" }),
    "CTRL-CNF-MALFORMED": mk("not-an-object"),
  };
  writeFileSync(join(cdir, "context.json"), JSON.stringify(cctx));
  writeFileSync(join(cdir, "keys.public.json"), JSON.stringify({ issuer: iss.publicKey.export({ format: "jwk" }), holder: hold.publicKey.export({ format: "jwk" }) }));
  return published.map(({ id }) => {
    const tok = tokens[id];
    if (tok === undefined) return { id, want: "(registered control unknown to this kit)", got: "NOT_RUN", ok: false };
    writeFileSync(join(cdir, "inputs", `${id}.txt`), `${tok}\n`);
    const got = nativeOf(call(def, python, cdir, "LF2-CONTROLS", id, `inputs/${id}.txt`));
    const pubFile = join(runDir, "controls", `${id}.stdout`);
    let want = "(published control output missing)";
    if (existsSync(pubFile)) { try { want = nativeOf(JSON.parse(readFileSync(pubFile, "utf8").trim()) as Record<string, unknown>); } catch { want = "(published control output unreadable)"; } }
    return { id, want, got, ok: got === want };
  });
}
function mdocControls(def: RunDef, python: string, dir: string): { id: string; want: string; got: string; ok: boolean }[] {
  const ctx = JSON.parse(readFileSync(join(dir, "context.json"), "utf8")) as { iacaPem: string };
  const ta = createHash("sha256").update(Buffer.from(ctx.iacaPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64")).digest("hex");
  const ok = call(def, python, dir, def.corpus.corpusId, "MD-C01", "inputs/MD-C01.txt", true);
  const echo = ((ok?.["configuration"] as Record<string, unknown> | undefined)?.["passed"] as Record<string, unknown> | undefined)?.["trustAnchorSha256"];
  const cl = call(def, python, dir, def.corpus.corpusId, "MD-C03", "inputs/MD-C03.txt", false);
  return [
    { id: "CTRL-OK", want: "ACCEPT", got: nativeOf(ok), ok: ok?.["verdict"] === "ACCEPT" },
    { id: "CTRL-ECHO", want: ta, got: String(echo), ok: echo === ta },
    { id: "CTRL-CLOCK-AUTH0", want: "REJECT:MSO_VALIDITY_AT_VERIFICATION_TIME (real host date)", got: nativeOf(cl), ok: cl?.["verdict"] === "REJECT" && cl?.["libraryCheckId"] === "MSO_VALIDITY_AT_VERIFICATION_TIME" },
  ];
}

export interface CaseRow { caseId: string; native: string; publishedNative: string; publishedGraded: string; discrepancy: boolean }
/** The pinned venv made by scripts/install-adapters.mjs, else "python" on PATH. */
export function defaultPython(): string {
  for (const p of [cfg("python-sd-jwt", "py/venv/Scripts/python.exe"), cfg("python-sd-jwt", "py/venv/bin/python")]) if (existsSync(p)) return p;
  return "python";
}
export function runReproduction(runName: string, python = defaultPython(), resultsRoot = join(KIT, "results"), corpusRoot = CORPUS_ROOT): { status: "CONTROL-FAILED" | "DONE"; controls: { id: string; want: string; got: string; ok: boolean }[]; rows: CaseRow[] } {
  const def = RUNS[runName];
  if (def === undefined) throw new Error(`unknown run ${runName}; one of ${Object.keys(RUNS).join(", ")}`);
  const runDir = join(resultsRoot, runName);
  const dir = join(corpusRoot, def.corpus.dir);
  // 1. the frozen corpus: recorded input and freeze roots (throws on any tampered input)
  const corpus = loadFrozenCorpus(dir, { expectedInputRoot: def.corpus.inputRoot, expectedFreezeRoot: def.corpus.freezeRoot });
  // 2. controls FIRST; abort on any mismatch
  const controls = def.family === "sdjwt" ? sdjwtControls(def, python, runDir) : mdocControls(def, python, dir);
  if (controls.some((c) => !c.ok)) return { status: "CONTROL-FAILED", controls, rows: [] };
  // 3. the published run: its native lines and its graded observations
  const published = new Map((JSON.parse(readFileSync(join(runDir, "adapter-lines.json"), "utf8")) as Record<string, unknown>[]).map((l) => [String(l["caseId"]), nativeOf(l)]));
  const evidence = JSON.parse(readFileSync(join(runDir, "evidence.json"), "utf8")) as { plan: { tests: { id: string }[] }; recorderOutput: { observations: { testId: string; observed: string }[] } };
  const graded = new Map(evidence.recorderOutput.observations.map((o) => [o.testId, o.observed]));
  // A case whose published run recorded NO adapter line (graded under NORM-PROC-1.2, "no single JSON line") has the published native
  // state "no adapter line": the same state the runner reports when the adapter prints none. Read from the signed evidence, not assumed.
  for (const o of evidence.recorderOutput.observations as { testId: string; detail?: string }[]) {
    if (!published.has(o.testId) && /;rule=NORM-PROC-1\.2$/.test(o.detail ?? "")) published.set(o.testId, "ERROR(no adapter line)");
  }
  const cases = (corpus.json("CORPUS.json") as { cases: { caseId: string; input: string }[] }).cases.filter((c) => evidence.plan.tests.some((t) => t.id === c.caseId));
  const rows = cases.map((c) => {
    const native = nativeOf(call(def, python, dir, def.corpus.corpusId, c.caseId, c.input, true));
    const publishedNative = published.get(c.caseId) ?? "(no published native line)";
    return { caseId: c.caseId, native, publishedNative, publishedGraded: graded.get(c.caseId) ?? "(not graded)", discrepancy: native !== publishedNative };
  });
  return { status: "DONE", controls, rows };
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const a = process.argv.slice(2);
  const flag = (n: string): string | undefined => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : undefined; };
  const runName = flag("--run");
  if (runName === undefined) { console.error(`usage: native-runner.ts --run <${Object.keys(RUNS).join("|")}> [--python <exe>]`); process.exit(1); }
  // G15 (v1.0.1): a run whose frozen corpus has withheld artifacts cannot be re-executed from the public release; say so in one line
  const def = RUNS[runName];
  if (def !== undefined) {
    const withheld = [...readWithheldList(CORPUS_ROOT).values()].filter((w) => w.path.startsWith(`${def.corpus.dir}/`) && !existsSync(join(CORPUS_ROOT, w.path)));
    if (withheld.length > 0) {
      console.error(`REFUSED: ${runName} cannot be re-executed from the public release: ${String(withheld.length)} artifact(s) of its frozen corpus ${def.corpus.dir} are withheld (${withheld.map((w) => w.path).join(", ")}; listed with their SHA-256 in packages/referee/corpus/WITHHELD-ARTIFACTS.tsv). Its published receipt can still be checked: cd packages/verify && node ../../node_modules/tsx/dist/cli.mjs src/recheck.ts ../repro/results/${runName}`);
      process.exit(5);
    }
  }
  const r = runReproduction(runName, flag("--python") ?? defaultPython());
  console.log(`run ${runName}: controls`);
  for (const c of r.controls) console.log(`  ${c.ok ? "ok      " : "MISMATCH"} ${c.id}  want ${c.want}  got ${c.got}`);
  if (r.status === "CONTROL-FAILED") { console.log("ABORTED: a registered control did not reproduce; no corpus case was run."); process.exit(2); }
  console.log(`\ncase | native | published native | published graded`);
  for (const x of r.rows) console.log(`${x.caseId} | ${x.native} | ${x.publishedNative} | ${x.publishedGraded}${x.discrepancy ? "  <- DISCREPANCY (report and investigate)" : ""}`);
  console.log(`\n${NOTICE}`);
  process.exit(r.rows.some((x) => x.discrepancy) ? 4 : 0);
}
