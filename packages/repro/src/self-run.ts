// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. PUBLIC self-run runner ("test your own library", v1.0.1; registration items/launch/V1.0.1-REGISTRATION.md).
// Feeds every case of ONE published corpus that has a published grading map to ONE adapter (adapter contract 1, docs/ADAPTER-CONTRACT.md),
// grades each case with NORM-PROC-1 exactly as the official LF2 runner applies it, and writes a report plus a receipt signed with a TEST
// key that the user supplies. Everything it writes is labelled SELF-RUN: it is not a Black Box Protocol result.
// usage: tsx src/self-run.ts run --corpus <corpusId> --adapter "<command>" --declaration <adapter.json> --out <dir>
//                              (--key <test-key.pem> | --new-test-key <path>) [--budget-ms <n>]
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as nodeSign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadFrozenCorpus } from "../../verify/src/corpus.ts";
import { buildCoseSign1, buildProtectedHeadersBytes, buildSigStructure, EDDSA_ALG } from "../../core/src/cose.ts";
import { classifyFaults } from "./fault-rules.ts";

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const CORPUS_ROOT = resolve(KIT, "../referee/corpus");
export const GRADING_ROOT = resolve(KIT, "../referee/grading");
export const SELF_RUN_LABEL = "SELF-RUN: produced by the party that ran it. Not a Black Box Protocol result; not reviewed or ratified by Black Box Protocol.";
/** Integrity pins of the published grading maps (registration section 3). A map file not listed here is refused. */
export const GRADING_MAP_PINS: Readonly<Record<string, string>> = { "LF2-CASE-CHECKS-v2.json": "ce1a717128af85b95bf81c1df61d2e2256eaedd987e9bafac84daf779cedbd76" };
export const DEFAULT_BUDGET_MS = 30_000;
const CAPABILITIES = ["PARSE", "DIGEST", "SIGNATURE", "KEY-BINDING", "VC-PROFILE", "ISSUER-METADATA"];

export class SelfRunRefusal extends Error { constructor(readonly code: string, message: string) { super(`${code}: ${message}`); } }
const sha256hex = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
const canon = (v: unknown): string => JSON.stringify(v, (_k, x: unknown) => (x !== null && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x as Record<string, unknown>).sort(([p], [q]) => (p < q ? -1 : 1))) : x));

// ---- adapter declaration (docs/schemas/adapter-declaration-1.schema.json) -------------------------------------------------
export type RejectionRule = { kind: "origin-field" } | { kind: "lf2-js"; libraryDist: string } | { kind: "lf2-python" };
export interface Declaration {
  schema: "bb-adapter-declaration-1"; adapterId: string; library: { name: string; version: string };
  adapterClass: "VERIFIER" | "LIMITED"; nativeOperation: string; capabilities: string[]; availableChecks: string[];
  reportsCallbackFaults: boolean; faultMode: "A7" | "A9"; rejectionRule: RejectionRule;
}
export function parseDeclaration(raw: unknown): Declaration {
  const bad = (why: string): never => { throw new SelfRunRefusal("BAD_DECLARATION", why); };
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return bad("not a JSON object");
  const d = raw as Record<string, unknown>;
  if (d["schema"] !== "bb-adapter-declaration-1") bad("schema must be bb-adapter-declaration-1");
  const str = (v: unknown, n: string): string => (typeof v === "string" && v.length > 0 && v.length <= 200 ? v : bad(`${n} must be a non-empty string`));
  const lib = d["library"] as Record<string, unknown> | undefined;
  if (lib === undefined || typeof lib !== "object") bad("library {name, version} is required");
  const list = (v: unknown, n: string): string[] => (Array.isArray(v) && v.every((x) => typeof x === "string") ? (v as string[]) : bad(`${n} must be an array of strings`));
  const caps = list(d["capabilities"], "capabilities");
  for (const c of caps) if (!CAPABILITIES.includes(c)) bad(`unknown capability ${c}`);
  if (d["adapterClass"] !== "VERIFIER" && d["adapterClass"] !== "LIMITED") bad("adapterClass must be VERIFIER or LIMITED");
  if (typeof d["reportsCallbackFaults"] !== "boolean") bad("reportsCallbackFaults must be true or false");
  const fm = d["faultMode"] ?? "A9";
  if (fm !== "A7" && fm !== "A9") bad("faultMode must be A7 or A9");
  const rr = d["rejectionRule"] as Record<string, unknown> | undefined;
  let rule: RejectionRule;
  if (rr === undefined || rr["kind"] === "origin-field") rule = { kind: "origin-field" };
  else if (rr["kind"] === "lf2-js") rule = { kind: "lf2-js", libraryDist: str(rr["libraryDist"], "rejectionRule.libraryDist") };
  else if (rr["kind"] === "lf2-python") rule = { kind: "lf2-python" };
  else return bad("rejectionRule.kind must be origin-field, lf2-js or lf2-python");
  return { schema: "bb-adapter-declaration-1", adapterId: str(d["adapterId"], "adapterId"), library: { name: str(lib?.["name"], "library.name"), version: str(lib?.["version"], "library.version") },
    adapterClass: d["adapterClass"] as "VERIFIER" | "LIMITED", nativeOperation: str(d["nativeOperation"], "nativeOperation"), capabilities: caps,
    availableChecks: list(d["availableChecks"], "availableChecks"), reportsCallbackFaults: d["reportsCallbackFaults"] as boolean, faultMode: fm as "A7" | "A9", rejectionRule: rule };
}

// ---- grading maps and corpora (no hard-coded run list: a corpus is runnable iff a pinned map lists it) ---------------------
export interface GradingMap { file: string; sha256: string; checks: Record<string, string>; cases: Record<string, Record<string, string[]>> }
export function loadGradingMaps(root = GRADING_ROOT): GradingMap[] {
  if (!existsSync(root)) return [];
  return readdirSync(root).filter((f) => f.endsWith(".json")).sort().map((f) => {
    const bytes = readFileSync(join(root, f)); const sha = sha256hex(bytes);
    if (GRADING_MAP_PINS[f] !== sha) throw new SelfRunRefusal("GRADING_MAP_TAMPERED", `${f} sha256 ${sha} is not its pinned value`);
    const j = JSON.parse(bytes.toString("utf8")) as { checks: Record<string, string>; cases: Record<string, Record<string, string[]>> };
    return { file: f, sha256: sha, checks: j.checks, cases: j.cases };
  });
}
export function findCorpusDir(corpusId: string, root = CORPUS_ROOT): string {
  for (const d of readdirSync(root).sort()) {
    const p = join(root, d, "CORPUS.json");
    if (!existsSync(p)) continue;
    try { if ((JSON.parse(readFileSync(p, "utf8")) as { corpusId?: unknown }).corpusId === corpusId) return join(root, d); } catch { /* not a corpus */ }
  }
  throw new SelfRunRefusal("UNKNOWN_CORPUS", `no published corpus has corpusId ${corpusId}`);
}

// ---- adapter process (adapter contract 1: argv <corpusDir> <corpusId> <caseId> <inputRel>, one JSON line, exit 0) ---------
export function splitCommand(cmd: string): string[] {
  const out: string[] = []; let cur = ""; let q: string | null = null; let any = false;
  for (const ch of cmd) {
    if (q !== null) { if (ch === q) q = null; else cur += ch; continue; }
    if (ch === "\"" || ch === "'") { q = ch; any = true; continue; }
    if (/\s/.test(ch)) { if (cur !== "" || any) { out.push(cur); cur = ""; any = false; } continue; }
    cur += ch;
  }
  if (q !== null) throw new SelfRunRefusal("BAD_ADAPTER_COMMAND", "unbalanced quote in --adapter");
  if (cur !== "" || any) out.push(cur);
  if (out.length === 0) throw new SelfRunRefusal("BAD_ADAPTER_COMMAND", "--adapter is empty");
  // every case runs in a fresh temporary working directory, so a relative path that exists from the caller's directory is made absolute
  return out.map((t) => (!isAbsolute(t) && /[\\/]/.test(t) && existsSync(t) ? resolve(t) : t));
}
/** The directory of the adapter script: the first argument after the executable that is an existing file (else the executable's). */
function adapterDir(argv: string[]): string {
  for (const a of argv.slice(1)) { const p = resolve(a); try { if (existsSync(p) && statSync(p).isFile()) return dirname(p); } catch { /* next */ } }
  return dirname(resolve(argv[0] as string));
}

// ---- NORM-PROC-1 (registration section 4; the rules of the official LF2 runner; docs/ADAPTER-CONTRACT.md section 4) ------------
export type Observed = "ACCEPT" | "REJECT" | "NOT_SUPPORTED" | "ERROR" | "TIMEOUT";
export interface Graded { caseId: string; observed: Observed; rule: string; native: string | null; detail: string; configSha256: string | null }
const messageCache = new Map<string, RegExp[]>();
function libraryMessage(distFile: string, message: string): boolean {
  let pats = messageCache.get(distFile);
  if (pats === undefined) {
    const src = existsSync(distFile) ? readFileSync(distFile, "utf8") : "";
    pats = [...src.matchAll(/new Error\((?:"((?:[^"\\]|\\.)*)"|`((?:[^`\\]|\\.)*)`)\)/g)].map((m) => m[1] ?? (m[2] as string)).filter((lit) => !lit.includes("${")).map((lit) => {
      let txt = lit; try { txt = JSON.parse(`"${lit.replace(/"/g, "\\\"")}"`) as string; } catch { /* keep raw */ }
      return new RegExp(`^${txt.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "s");
    });
    messageCache.set(distFile, pats);
  }
  return pats.some((p) => p.test(message));
}
function isLibraryRejection(rule: RejectionRule, rej: Record<string, unknown>, dir: string): boolean {
  if (rule.kind === "origin-field") return rej["origin"] === "library";
  if (rule.kind === "lf2-python") return (rej["isValueError"] === true || rej["isJWException"] === true) && rej["throughLibrary"] === true;
  const dist = isAbsolute(rule.libraryDist) ? rule.libraryDist : join(dir, rule.libraryDist);
  return rej["libraryErrorClass"] === true || (rej["throughLibrary"] === true && (rej["errorClass"] === "SyntaxError" || (rej["errorClass"] === "Error" && libraryMessage(dist, String(rej["message"])))));
}
export interface CaseSpec { corpusDir: string; corpusId: string; caseId: string; input: string; inputSha256: string; requiredCapabilities: string[]; requiredChecks: string[] | undefined }
export function gradeCase(argv: string[], decl: Declaration, c: CaseSpec, budgetMs: number, rawDir: string | null): Graded {
  const t0 = Date.now();
  const cwd = mkdtempSync(join(tmpdir(), "bb-self-run-"));
  const p = spawnSync(argv[0] as string, [...argv.slice(1), c.corpusDir, c.corpusId, c.caseId, c.input], { cwd, timeout: budgetMs, maxBuffer: 4 << 20, windowsHide: true });
  const ms = Date.now() - t0;
  const so = new Uint8Array(p.stdout ?? new Uint8Array(0)), se = new Uint8Array(p.stderr ?? new Uint8Array(0));
  if (rawDir !== null) { writeFileSync(join(rawDir, `${c.caseId}.stdout`), so, { flag: "wx" }); writeFileSync(join(rawDir, `${c.caseId}.stderr`), se, { flag: "wx" }); }
  let detail = `stdoutSha256=${sha256hex(so)};stderrSha256=${sha256hex(se)};exit=${String(p.status)};ms=${String(ms)}`;
  const done = (observed: Observed, rule: string, native: string | null = null, configSha256: string | null = null): Graded => ({ caseId: c.caseId, observed, rule: `NORM-PROC-1.${rule}`, native, detail: `${detail};rule=NORM-PROC-1.${rule}`, configSha256 });
  if (p.error !== undefined) {
    if ((p.error as NodeJS.ErrnoException).code === "ETIMEDOUT" || p.signal !== null && ms >= budgetMs) return done("TIMEOUT", "1");
    detail += `;spawn=${p.error.message.slice(0, 200)}`; return done("ERROR", "1");
  }
  const text = Buffer.from(so).toString("utf8").trim();
  const ls = text === "" ? [] : text.split(/\r?\n/);
  let o: Record<string, unknown> | null = null;
  if (p.status === 0 && ls.length === 1) { try { const v = JSON.parse(ls[0] as string) as unknown; o = v !== null && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : null; } catch { o = null; } }
  if (o === null) return done("ERROR", "2");
  const cfg = (o["configuration"] as Record<string, unknown> | undefined)?.["passed"] ?? null;
  const configSha256 = sha256hex(canon(cfg)); detail += `;configSha256=${configSha256}`;
  const lib = (o["library"] ?? {}) as Record<string, unknown>;
  const rej = o["rejection"] as Record<string, unknown> | null | undefined;
  if (o["schema"] !== "bb-eu-adapter-result-2" || o["adapterId"] !== decl.adapterId || lib["version"] !== decl.library.version || o["corpusId"] !== c.corpusId || o["caseId"] !== c.caseId || o["inputSha256"] !== c.inputSha256) return done("ERROR", "3", null, configSha256);
  const accept = o["verdict"] === "ACCEPT" && rej === null;
  const reject = o["verdict"] === "REJECT" && rej !== null && typeof rej === "object" && typeof rej["errorClass"] === "string" && (rej["errorClass"] as string).length > 0;
  if (!accept && !reject) return done("ERROR", "6", null, configSha256);
  let libVerdict: "ACCEPT" | "REJECT" | "ERROR" = "ACCEPT";
  if (reject) { libVerdict = isLibraryRejection(decl.rejectionRule, rej as Record<string, unknown>, adapterDir(argv)) ? "REJECT" : "ERROR"; detail += `;class=${String((rej as Record<string, unknown>)["errorClass"]).slice(0, 120)}`; }
  const missing = c.requiredCapabilities.filter((x) => !decl.capabilities.includes(x));
  const unavailable = c.requiredChecks === undefined ? null : c.requiredChecks.filter((x) => !decl.availableChecks.includes(x));
  if (unavailable === null) detail += ";caseChecks=MISSING"; else missing.push(...unavailable.map((x) => `check:${x}`));
  detail += `;native=${libVerdict}`;
  const faults = o["callbackFaults"];
  if (decl.reportsCallbackFaults && !Array.isArray(faults)) return done("ERROR", "3", libVerdict, configSha256);
  if (Array.isArray(faults) && faults.length > 0) {
    detail += `;callbackFaults=${JSON.stringify(faults).slice(0, 400)}`;
    const r = classifyFaults(faults, libVerdict, decl.faultMode);
    return done(r === "4b" || r === "4c" ? "NOT_SUPPORTED" : "ERROR", r, libVerdict, configSha256);
  }
  if (libVerdict === "ERROR") return done("ERROR", "5a", libVerdict, configSha256);
  if (unavailable === null) return done("ERROR", "3c", libVerdict, configSha256);
  if (missing.length > 0) { detail += `;missingCapabilities=${missing.join("+")}`; return done("NOT_SUPPORTED", "4a", libVerdict, configSha256); }
  return done(libVerdict, libVerdict === "ACCEPT" ? "4" : "5", libVerdict, configSha256);
}

// ---- controls (LF2 A2-A9), built fresh with ephemeral keys, run BEFORE the corpus -----------------------------------------
export interface ControlResult { id: string; want: string; got: string; ok: boolean }
export function runControls(argv: string[], decl: Declaration, budgetMs: number): ControlResult[] {
  const cdir = mkdtempSync(join(tmpdir(), "bb-self-run-ctrl-")); mkdirSync(join(cdir, "inputs"));
  const b64u = (b: Uint8Array | string): string => Buffer.from(typeof b === "string" ? new TextEncoder().encode(b) : b).toString("base64url");
  const ref = 1767312000, cctx = { iss: "https://issuer.lf2-control.example", aud: "https://verifier.lf2-control.example", nonce: "lf2-control-nonce", referenceTimeUtc: "2026-01-02T00:00:00Z" };
  const iss = generateKeyPairSync("ed25519"), hold = generateKeyPairSync("ed25519"), ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jws = (h: unknown, pl: unknown, key: KeyObject): string => { const hp = `${b64u(JSON.stringify(h))}.${b64u(JSON.stringify(pl))}`; return `${hp}.${b64u(new Uint8Array(nodeSign(null, Buffer.from(hp), key)))}`; };
  const d = b64u("[\"lf2-control-salt-0001\", \"given_name\", \"Erika\"]");
  const dig = createHash("sha256").update(d, "ascii").digest("base64url");
  const mkCnf = (cnf: unknown): string => {
    const ij = jws({ alg: "EdDSA", typ: "example+sd-jwt" }, { iss: cctx.iss, iat: ref - 86400, exp: ref + 86400 * 365, ...(cnf === undefined ? {} : { cnf }), _sd_alg: "sha-256", _sd: [dig] }, iss.privateKey);
    const px = `${ij}~${d}~`;
    return px + jws({ alg: "EdDSA", typ: "kb+jwt" }, { iat: ref - 60, aud: cctx.aud, nonce: cctx.nonce, sd_hash: createHash("sha256").update(px, "ascii").digest("base64url") }, hold.privateKey);
  };
  const good = mkCnf({ jwk: hold.publicKey.export({ format: "jwk" }) });
  const [ij0] = good.split("~"); const [h0, p0, s0] = (ij0 as string).split("."); const sb = Buffer.from(s0 as string, "base64url"); sb[0] = (sb[0] as number) ^ 1;
  const ctrls: [string, string, string][] = [["CTRL-GOOD", good, "ACCEPT"], ["CTRL-BAD-PARSE", `${ij0}~${b64u("not a json array")}~${good.split("~").pop()}`, "REJECT"]];
  if (decl.availableChecks.includes("ISSUER_SIGNATURE")) ctrls.push(["CTRL-BAD-SIG", `${h0}.${p0}.${sb.toString("base64url")}~${good.split("~").slice(1).join("~")}`, "REJECT"]);
  if (decl.reportsCallbackFaults) {
    ctrls.push(["CTRL-ADAPTER-FAULT", mkCnf({ jwk: { kty: "OKP", crv: "Ed25519", x: "AA" } }), "ERROR(5b)"]);
    ctrls.push(["CTRL-KEY-OUTSIDE-PROFILE", mkCnf({ jwk: ec.publicKey.export({ format: "jwk" }) }), "NOT_SUPPORTED(4b)"]);
    if (decl.faultMode === "A9") {
      ctrls.push(["CTRL-KEY-ABSENT", mkCnf(undefined), "DELEGATED_TO_CALLER(4c)"]);
      ctrls.push(["CTRL-CNF-NON-JWK", mkCnf({ kid: "holder-key-1" }), "NOT_SUPPORTED(4b)"]);
      ctrls.push(["CTRL-CNF-MALFORMED", mkCnf("not-an-object"), "ERROR(5b)"]);
    }
  }
  writeFileSync(join(cdir, "context.json"), JSON.stringify(cctx));
  writeFileSync(join(cdir, "keys.public.json"), JSON.stringify({ issuer: iss.publicKey.export({ format: "jwk" }), holder: hold.publicKey.export({ format: "jwk" }) }));
  return ctrls.map(([id, tok, want]) => {
    const bytes = Buffer.from(`${tok}\n`, "utf8");
    writeFileSync(join(cdir, "inputs", `${id}.txt`), bytes);
    const g = gradeCase(argv, decl, { corpusDir: cdir, corpusId: "LF2-CONTROLS", caseId: id, input: `inputs/${id}.txt`, inputSha256: sha256hex(bytes), requiredCapabilities: [], requiredChecks: [] }, budgetMs, null);
    const r = g.rule.slice("NORM-PROC-1.".length);
    const got = r === "5b" ? "ERROR(5b)" : r === "4b" ? "NOT_SUPPORTED(4b)" : r === "4c" ? "DELEGATED_TO_CALLER(4c)" : (g.native ?? (g.observed === "ERROR" || g.observed === "TIMEOUT" ? `${g.observed}(${r})` : g.observed));
    return { id, want, got, ok: got === want };
  });
}

// ---- the run ---------------------------------------------------------------------------------------------------------------
export interface SelfRunReport {
  label: string; schema: "bb-self-run-report-1"; corpusId: string; corpusFreezeRoot: string; gradingMap: { file: string; sha256: string };
  adapter: { command: string[]; declaration: Declaration; declarationSha256: string; availableChecksAre: "self-declared" };
  status: "CONTROL-FAILED" | "COMPLETE" | "INCOMPLETE"; controls: ControlResult[];
  counts: { planned: number; graded: number; matching: number; notSupported: number; delegatedToCaller: number; error: number; timeout: number } | null;
  cases: { caseId: string; expected: string; observed: string; rule: string; native: string | null; matches: boolean | null; detail: string }[];
  rules: string; runAt: string;
}
export function selfRun(o: { corpusId: string; adapter: string; declaration: unknown; budgetMs?: number; rawDir?: string | null; corpusRoot?: string; gradingRoot?: string; now?: string }): SelfRunReport {
  const decl = parseDeclaration(o.declaration);
  const argv = splitCommand(o.adapter);
  const maps = loadGradingMaps(o.gradingRoot);
  const map = maps.find((m) => m.cases[o.corpusId] !== undefined);
  const dir = findCorpusDir(o.corpusId, o.corpusRoot);
  if (map === undefined) throw new SelfRunRefusal("NO_GRADING_MAP", `${o.corpusId} has no published grading map in this release; self-run grading is available for: ${maps.flatMap((m) => Object.keys(m.cases)).join(", ")}`);
  for (const x of decl.availableChecks) if (map.checks[x] === undefined) throw new SelfRunRefusal("BAD_DECLARATION", `availableChecks names ${x}, which ${map.file} does not define`);
  const corpus = loadFrozenCorpus(dir); // recorded input, expectations and freeze roots; any tampered file refuses the run
  const budgetMs = o.budgetMs ?? DEFAULT_BUDGET_MS;
  const base = { label: SELF_RUN_LABEL, schema: "bb-self-run-report-1" as const, corpusId: o.corpusId, corpusFreezeRoot: corpus.root.freezeRoot, gradingMap: { file: map.file, sha256: map.sha256 },
    adapter: { command: argv, declaration: decl, declarationSha256: sha256hex(canon(decl)), availableChecksAre: "self-declared" as const },
    rules: "NORM-PROC-1 (docs/ADAPTER-CONTRACT.md section 4)", runAt: o.now ?? new Date().toISOString() };
  const controls = runControls(argv, decl, budgetMs);
  if (controls.some((c) => !c.ok)) return { ...base, status: "CONTROL-FAILED", controls, counts: null, cases: [] };
  const rows = (corpus.json("CORPUS.json") as { cases: { caseId: string; input: string; inputSha256: string; requiredCapabilities?: string[] }[] }).cases;
  const exps = new Map((corpus.expectations as { cases: { caseId: string; expected: string }[] }).cases.map((e) => [e.caseId, e.expected]));
  const need = map.cases[o.corpusId] as Record<string, string[]>;
  if (o.rawDir) mkdirSync(o.rawDir, { recursive: true });
  let graded = rows.map((r) => gradeCase(argv, decl, { corpusDir: dir, corpusId: o.corpusId, caseId: r.caseId, input: r.input, inputSha256: r.inputSha256, requiredCapabilities: r.requiredCapabilities ?? [], requiredChecks: need[r.caseId] }, budgetMs, o.rawDir ?? null));
  // A2 (45-3): every line of the run must carry the same configuration digest, else every line is ERROR
  if (new Set(graded.map((g) => g.configSha256).filter((x) => x !== null)).size > 1) graded = graded.map((g) => ({ ...g, observed: "ERROR" as Observed, detail: `${g.detail};configurationDiffersAcrossLines` }));
  const cases = graded.map((g) => {
    const expected = exps.get(g.caseId) ?? "(none)";
    const delegated = g.observed === "NOT_SUPPORTED" && g.rule === "NORM-PROC-1.4c";
    const isGraded = g.observed === "ACCEPT" || g.observed === "REJECT";
    return { caseId: g.caseId, expected, observed: delegated ? "DELEGATED_TO_CALLER" : g.observed, rule: g.rule, native: g.native, matches: isGraded ? g.observed === expected : null, detail: g.detail };
  });
  const n = (f: (c: (typeof cases)[number]) => boolean): number => cases.filter(f).length;
  const counts = { planned: cases.length, graded: n((c) => c.matches !== null), matching: n((c) => c.matches === true), notSupported: n((c) => c.observed === "NOT_SUPPORTED"),
    delegatedToCaller: n((c) => c.observed === "DELEGATED_TO_CALLER"), error: n((c) => c.observed === "ERROR"), timeout: n((c) => c.observed === "TIMEOUT") };
  return { ...base, status: counts.error + counts.timeout > 0 ? "INCOMPLETE" : "COMPLETE", controls, counts, cases };
}

export function reportTable(r: SelfRunReport): string {
  const L: string[] = [r.label, "", `corpus ${r.corpusId} (freeze root ${r.corpusFreezeRoot}); grading map ${r.gradingMap.file}`, `adapter ${r.adapter.declaration.adapterId} (${r.adapter.declaration.library.name} ${r.adapter.declaration.library.version}); availableChecks self-declared`, `status ${r.status}`, "", "controls:"];
  for (const c of r.controls) L.push(`  ${c.ok ? "ok      " : "MISMATCH"} ${c.id}  want ${c.want}  got ${c.got}`);
  if (r.counts !== null) {
    const k = r.counts;
    L.push("", `ERROR ${String(k.error)}, TIMEOUT ${String(k.timeout)} (no grade; listed first)`, `NOT_SUPPORTED ${String(k.notSupported)}, DELEGATED_TO_CALLER ${String(k.delegatedToCaller)} (no grade)`, `graded ${String(k.graded)} of ${String(k.planned)} planned; ${String(k.matching)} match the registered expectation`, "", "case | expected | observed | rule");
    const order = (s: string): number => (s === "ERROR" || s === "TIMEOUT" ? 0 : s === "NOT_SUPPORTED" || s === "DELEGATED_TO_CALLER" ? 1 : 2);
    for (const c of [...r.cases].sort((a, b) => order(a.observed) - order(b.observed))) L.push(`${c.caseId} | ${c.expected} | ${c.observed} | ${c.rule}`);
  }
  L.push("", "These are expectation-match observations for one adapter configuration on the invoked path, not security ratings or rankings.", r.label);
  return `${L.join("\n")}\n`;
}

// ---- receipt: COSE_Sign1 over the canonical report, Ed25519, signed with the user's TEST key --------------------------------
export function newTestKey(path: string): KeyObject {
  if (existsSync(path)) throw new SelfRunRefusal("KEY_EXISTS", `${path} exists; refusing to overwrite`);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  writeFileSync(path, privateKey.export({ type: "pkcs8", format: "pem" }), { flag: "wx", mode: 0o600 });
  writeFileSync(`${path}.pub.hex`, `${Buffer.from(publicKey.export({ type: "spki", format: "der" })).subarray(-32).toString("hex")}\n`, { flag: "wx" });
  return privateKey;
}
export function loadTestKey(path: string): KeyObject {
  const k = createPrivateKey(readFileSync(path));
  if (k.asymmetricKeyType !== "ed25519") throw new SelfRunRefusal("BAD_KEY", "the TEST key must be an Ed25519 private key (PKCS#8 PEM)");
  return k;
}
export function signReport(r: SelfRunReport, key: KeyObject, nonce: Uint8Array = new Uint8Array(randomBytes(16))): { cose: Uint8Array; publicKeyHex: string } {
  const payload = new TextEncoder().encode(canon(r));
  const prot = buildProtectedHeadersBytes({ alg: EDDSA_ALG, issuerId: `self-run:${r.adapter.declaration.adapterId}`, keyVersion: 1, nonce, counter: 1n, timestamp: r.runAt, bundleVersion: 1, streamId: `self-run:${r.corpusId}` });
  const sig = new Uint8Array(nodeSign(null, Buffer.from(buildSigStructure(prot, payload)), key));
  const pub = Buffer.from(createPublicKey(key).export({ type: "spki", format: "der" })).subarray(-32).toString("hex");
  return { cose: buildCoseSign1(prot, payload, sig), publicKeyHex: pub };
}

// ---- CLI ---------------------------------------------------------------------------------------------------------------------
const USAGE = "usage: self-run run --corpus <corpusId> --adapter \"<command>\" --declaration <adapter.json> --out <dir> (--key <test-key.pem> | --new-test-key <path>) [--budget-ms <n>]\n       self-run list";
if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const a = process.argv.slice(2);
  const flag = (n: string): string | undefined => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : undefined; };
  try {
    if (a[0] === "list") {
      for (const m of loadGradingMaps()) for (const id of Object.keys(m.cases)) console.log(`${id}\t${String(Object.keys(m.cases[id] ?? {}).length)} cases\t${m.file}`);
      process.exit(0);
    }
    const corpusId = flag("--corpus"), adapter = flag("--adapter"), declPath = flag("--declaration"), out = flag("--out");
    if (a[0] !== "run" || corpusId === undefined || adapter === undefined || declPath === undefined || out === undefined || (flag("--key") === undefined) === (flag("--new-test-key") === undefined)) { console.error(USAGE); process.exit(1); }
    const outDir = resolve(out);
    if (existsSync(outDir)) throw new SelfRunRefusal("OUTPUT_EXISTS", `${outDir} exists; choose a new --out directory`);
    const nk = flag("--new-test-key");
    const key = nk !== undefined ? newTestKey(resolve(nk)) : loadTestKey(resolve(flag("--key") as string));
    const budget = flag("--budget-ms");
    const report = selfRun({ corpusId, adapter, declaration: JSON.parse(readFileSync(resolve(declPath), "utf8")) as unknown, budgetMs: budget === undefined ? DEFAULT_BUDGET_MS : Number(budget), rawDir: join(outDir, "raw") });
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, "report.json"), `${JSON.stringify(report, null, 1)}\n`, { flag: "wx" });
    writeFileSync(join(outDir, "report.txt"), reportTable(report), { flag: "wx" });
    const { cose, publicKeyHex } = signReport(report, key);
    writeFileSync(join(outDir, "receipt.SELF-RUN.cose"), cose, { flag: "wx" });
    writeFileSync(join(outDir, "receipt.SELF-RUN.pub.hex"), `${publicKeyHex}\n`, { flag: "wx" });
    process.stdout.write(reportTable(report));
    process.exit(report.status === "CONTROL-FAILED" ? 2 : report.status === "INCOMPLETE" ? 3 : 0);
  } catch (e) {
    if (e instanceof SelfRunRefusal) { console.error(e.message); process.exit(5); }
    if (e instanceof Error && e.name === "CorpusIntegrityError") { console.error(`CORPUS_INTEGRITY: ${e.message}`); process.exit(5); }
    throw e;
  }
}
