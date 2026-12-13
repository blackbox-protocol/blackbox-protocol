// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. PUBLIC re-check of EVERY published referee result receipt (B5; freeze 5 section C,
// items/launch/FREEZE-5-REGISTRATION.md). For each folder holding a receipt.cbor:
//   1. TRUST (data only; no issuer name or key label in this file): the signer is resolved from the published TEST trust material:
//      the root-signed bundle (referee-trust-root.TEST.json + its signed bundle, checked with @blackbox/core signer-trust at the
//      receipt time), else the published JSON bundles (*.cli-bundle.TEST.json). An issuer in none of them FAILS. TEST keys give
//      format and integrity checks only, never an authenticated publisher identity;
//   2. the signature verifies and every signed binding is re-derived from evidence.json (plan, recorder output, judge, checker);
//   3. every pinned plan component present on this host is re-hashed (a different hash FAILS; an absent one is INCOMPLETE);
//   4. every corpus the plan names is found BY ITS OWN corpusId among the corpus folders of the tree; its roots are read from its
//      ROOT-SHA256.txt and re-derived; the plan's expectations must equal the corpus EXPECTATIONS (else FAIL);
//   5. run-exit.json, where published, must name this receipt (receiptSha256, receiptContentHash, counter), else FAIL;
//   6. chained receipts (a prev_hash in the protected header) are checked per stream: the signed prev_hash must equal the recomputed
//      content hash of the previous receipt. A gap is accepted ONLY for a counter listed in a published withheld-links file
//      (*.withheld-links.json), reported as one WITHHELD_LINK with its statement; it is never reconstructed. Any other gap FAILS.
// Every INCOMPLETE carries reason codes from INCOMPLETE_REASONS; nothing else may make a receipt INCOMPLETE.
// Usage: node --experimental-strip-types src/recheck.ts [<dir> ...] [--components <dir>] [--corpora <dir>] [--trust <dir>]... [--chain]
//   no <dir>: packages/repro/results and items/launch/results of this tree. --chain: print and judge the chain check only.
// Exit: 0 all PASS; 3 no FAIL but some INCOMPLETE; 1 any FAIL, a chain break, an unregistered reason, or nothing found.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnvelope, receiptContentHash, serializeKeyId, sha256 } from "@blackbox/core";
import type { KeyId, TrustAnchorBundle } from "@blackbox/core";
import { parseProtectedHeaders } from "../../core/src/cose.ts";
import { resolveSigner } from "../../core/src/signer-trust.ts";
import { checkFrozenCorpusWithWithheld, parseRootRecord, readWithheldList } from "./corpus.ts";
import { receiptNotEvaluated, verifyReceipt } from "./receipt-verify.ts";
import type { Evidence } from "./types.ts";

const HERE = fileURLToPath(new URL(".", import.meta.url));
/** Default locations inside the public tree. */
export const DEFAULT_CORPORA = join(HERE, "../../referee/corpus");
/** The public reproduction kit lays out each reference configuration exactly as its receipts pin it. */
export const DEFAULT_COMPONENTS = join(HERE, "../../repro/configs");
/** Published TEST trust material (public keys and bundles only). */
export const DEFAULT_TRUST_DIRS: readonly string[] = [join(HERE, "../../referee/trust"), join(HERE, "../../repro/trust")];
/** Every published receipt of the release. */
export const DEFAULT_RESULTS_DIRS: readonly string[] = [join(HERE, "../../repro/results"), join(HERE, "../../../items/launch/results")];

export type Status = "PASS" | "FAIL" | "INCOMPLETE";
/** The registered INCOMPLETE reasons (freeze 5 C6). */
export const INCOMPLETE_REASONS = ["CORPUS_NOT_IN_RELEASE", "CORPUS_ARTIFACTS_WITHHELD", "COMPONENTS_NOT_ON_HOST", "WITHHELD_LINK"] as const;
export type IncompleteReason = (typeof INCOMPLETE_REASONS)[number];
/** VERIFY-NOT-EVALUATED-1 (reporting only): `notEvaluated` lists the axes the core verifier returned as "not_evaluated" (replay, chain);
 *  null when the receipt failed before the axes were known. It never changes `status`, `reasons` or the exit code. */
export interface RunResult { readonly run: string; readonly status: Status; readonly detail: string; readonly reasons: readonly IncompleteReason[]; readonly notEvaluated: readonly string[] | null }
export interface RecheckOptions { readonly components?: string | undefined; readonly corpora?: string | undefined; readonly trustDirs?: readonly string[] | undefined }

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
type Comp = { artifact_path: string; artifact_sha256: string; byte_length?: number };
const comps = (e: Evidence): Comp[] => (e.plan as unknown as { components?: Comp[] }).components ?? [];

// ------------------------------------------------------------------------------------------------------------------------- trust
interface RootTrust { readonly signed: Uint8Array; readonly rootPublicKey: Uint8Array; readonly expectedRootKeyId: string; readonly minBundleVersion: number; readonly source: string }
export interface PublishedTrust { readonly roots: readonly RootTrust[]; readonly keys: ReadonlyMap<string, { pk: Uint8Array; bundleVersion: number; source: string }>; readonly revoked: ReadonlySet<string> }
const unhex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, "hex"));

/** Loads every published TEST trust file of the given folders. Throws on a malformed file or a key ID bound to two different keys. */
export function loadPublishedTrust(dirs: readonly string[] = DEFAULT_TRUST_DIRS): PublishedTrust {
  const roots: RootTrust[] = []; const keys = new Map<string, { pk: Uint8Array; bundleVersion: number; source: string }>(); const revoked = new Set<string>();
  for (const dir of dirs) {
    if (!existsSync(dir)) continue;
    for (const f of readdirSync(dir).sort()) {
      const p = join(dir, f);
      if (/^.+-trust-root\.TEST\.json$/.test(f)) {
        const c = JSON.parse(readFileSync(p, "utf8")) as { trustedRootPublicKeyHex: string; expectedRootKeyId: string; minBundleVersion: number; signedBundleFile: string; signedBundleSha256: string };
        const signed = new Uint8Array(readFileSync(join(dir, c.signedBundleFile)));
        if (hex(sha256(signed)) !== c.signedBundleSha256) throw new Error(`${f}: signed bundle sha256 is not the recorded ${c.signedBundleSha256}`);
        roots.push({ signed, rootPublicKey: unhex(c.trustedRootPublicKeyHex), expectedRootKeyId: c.expectedRootKeyId, minBundleVersion: c.minBundleVersion, source: f });
      } else if (/\.cli-bundle\.TEST\.json$/.test(f)) {
        const b = JSON.parse(readFileSync(p, "utf8")) as { bundleVersion: number; authorizedIssuers: KeyId[]; publicKeysByKeyId: Record<string, string>; revokedKeyIds: string[] };
        if (!Array.isArray(b.authorizedIssuers) || typeof b.publicKeysByKeyId !== "object") throw new Error(`${f}: not a trust bundle`);
        for (const r of b.revokedKeyIds ?? []) revoked.add(r);
        for (const k of b.authorizedIssuers) {
          const id = serializeKeyId(k); const pkHex = b.publicKeysByKeyId[id];
          if (typeof pkHex !== "string" || !/^[0-9a-f]{64}$/.test(pkHex)) throw new Error(`${f}: no public key for ${id}`);
          const prev = keys.get(id);
          if (prev !== undefined && hex(prev.pk) !== pkHex) throw new Error(`${f}: ${id} is bound to a different key in ${prev.source}`);
          if (prev === undefined) keys.set(id, { pk: unhex(pkHex), bundleVersion: b.bundleVersion, source: f });
        }
      }
    }
  }
  return { roots, keys, revoked };
}

type Signer = { ok: true; keyId: KeyId; bundle: TrustAnchorBundle; via: string } | { ok: false; why: string };
function resolvePublishedSigner(trust: PublishedTrust, issuerId: string, keyVersion: number, timestamp: string): Signer {
  // A root-signed bundle lists signers by key ID (64 lowercase hex); a named issuer is never looked up there.
  for (const r of /^[0-9a-f]{64}$/.test(issuerId) ? trust.roots : []) {
    const res = resolveSigner(r.signed, { trustedRootPublicKey: r.rootPublicKey, expectedRootKeyId: r.expectedRootKeyId, minBundleVersion: r.minBundleVersion, now: timestamp }, issuerId, timestamp);
    if (res.ok && res.coreBundle !== undefined && res.coreKeyId !== undefined) {
      if (res.coreKeyId.keyVersion !== keyVersion) return { ok: false, why: `signer key version ${keyVersion} is not the bundle's ${res.coreKeyId.keyVersion}` };
      return { ok: true, keyId: res.coreKeyId, bundle: res.coreBundle, via: `root-signed ${r.source}` };
    }
    if (res.code !== "UNKNOWN_SIGNER") return { ok: false, why: `signer trust (${r.source}): ${res.code} ${res.detail}` };
  }
  const keyId: KeyId = { issuerId, keyVersion }; const id = serializeKeyId(keyId);
  if (trust.revoked.has(id)) return { ok: false, why: `signer ${id} is revoked in a published bundle` };
  const k = trust.keys.get(id);
  if (k === undefined) return { ok: false, why: `issuer ${id} is in no published trust bundle` };
  return { ok: true, keyId, bundle: { bundleVersion: k.bundleVersion, authorizedIssuers: [keyId], publicKeysByKeyId: new Map([[id, k.pk]]), revokedKeyIds: new Set<string>() }, via: k.source };
}

// ----------------------------------------------------------------------------------------------------------------------- corpora
/** corpusId -> corpus folder name, read from each folder's own corpus.json / CORPUS.json (a folder without one is not a frozen corpus). */
export function indexCorpora(corporaRoot: string): Map<string, string> {
  const m = new Map<string, string>();
  if (!existsSync(corporaRoot)) return m;
  for (const d of readdirSync(corporaRoot).sort()) {
    const dir = join(corporaRoot, d);
    if (!statSync(dir).isDirectory()) continue;
    for (const f of ["corpus.json", "CORPUS.json"]) {
      const p = join(dir, f);
      if (!existsSync(p)) continue;
      const j = JSON.parse(readFileSync(p, "utf8")) as { corpusId?: unknown; id?: unknown };
      const id = typeof j.corpusId === "string" ? j.corpusId : typeof j.id === "string" ? j.id : null;
      if (id === null) continue;
      if (m.has(id) && m.get(id) !== d) throw new Error(`corpus id ${id} is claimed by both ${m.get(id)} and ${d}`);
      m.set(id, d);
    }
  }
  return m;
}

// --------------------------------------------------------------------------------------------------------------------- one run
function findRunDirs(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out;
  if (existsSync(join(dir, "receipt.cbor"))) out.push(dir);
  for (const e of readdirSync(dir).sort()) { const p = join(dir, e); if (e !== "node_modules" && e !== "raw" && statSync(p).isDirectory()) findRunDirs(p, out); }
  return out;
}
interface Header { issuerId: string; keyVersion: number; timestamp: string; counter: bigint; streamId?: string | undefined; prevHash?: Uint8Array | null | undefined }
function header(receipt: Uint8Array): Header {
  const h = parseProtectedHeaders(parseEnvelope(receipt).protectedHeaders) as unknown as Record<string, unknown>;
  const issuerId = h["issuerId"], ts = h["timestamp"], kv = h["keyVersion"], ctr = h["counter"];
  if (typeof issuerId !== "string" || typeof ts !== "string") throw new Error("protected header fields not found");
  return { issuerId, keyVersion: Number(kv as number | bigint), timestamp: ts, counter: BigInt(ctr as number | bigint), streamId: h["streamId"] as string | undefined, prevHash: h["prevHash"] as Uint8Array | null | undefined };
}
/** The component root: the candidate directory holding the most pinned components WITH their pinned hash (null when no candidate
 *  holds any). Freeze 5 fix (CI 46866332274): a different adapter at the same relative path (KB1 vs the kit's LF2 adapter) is not
 *  this run's component; inside the chosen root, a present component with another hash still FAILS. */
function componentRoot(evidence: Evidence, base: string, receiptSha: string): string | null {
  const cs = comps(evidence);
  if (cs.length === 0) return base;
  const matching = (r: string): number => cs.filter((c) => { const p = join(r, c.artifact_path); return existsSync(p) && hex(sha256(new Uint8Array(readFileSync(p)))) === c.artifact_sha256; }).length;
  // Freeze-6 candidate fix (command smoke test; FREEZE-6-CANDIDATE-REGISTRATION.md): with a PROVENANCE.json, a config folder is a
  // component root ONLY for the receipts it declares, so a config that merely shares library files with another run (KB1 vs the kit's
  // LF2 adapter) is never taken as that run's root. Inside a declared root, a present component with another hash still FAILS.
  const declared = declaredRoots(base, receiptSha);
  if (declared !== null) return declared.find((r) => existsSync(r)) ?? null;
  const scored = [...(existsSync(base) ? readdirSync(base).map((d) => join(base, d)) : []), base].filter((r) => existsSync(r) && statSync(r).isDirectory()).map((r) => ({ r, n: matching(r) })).filter((x) => x.n > 0);
  scored.sort((a, b) => b.n - a.n);
  return scored[0]?.r ?? null;
}

/** null: the components folder has no PROVENANCE.json (the freeze-5 rule applies). Otherwise the config folders that declare this
 *  receipt: a PROVENANCE `run` entry whose published copy (`copiedTo`, relative to the repository root) holds a receipt with this SHA-256. */
function declaredRoots(base: string, receiptSha: string): string[] | null {
  const pf = join(base, "PROVENANCE.json");
  if (!existsSync(pf)) return null;
  const entries = JSON.parse(readFileSync(pf, "utf8")) as Array<{ config?: string; run?: string; copiedTo?: string }>;
  const repoRoot = resolve(base, "../../..");
  const out: string[] = [];
  for (const e of entries) {
    if (typeof e.config !== "string" || typeof e.copiedTo !== "string") continue;
    const rc = join(repoRoot, e.copiedTo.replace(/\\/g, "/"), "receipt.cbor");
    if (existsSync(rc) && hex(sha256(new Uint8Array(readFileSync(rc)))) === receiptSha) out.push(join(base, e.config));
  }
  return out;
}

let trustCache:{ key: string; trust: PublishedTrust } | null = null;
function trustFor(dirs: readonly string[]): PublishedTrust {
  const key = dirs.join("\n");
  if (trustCache === null || trustCache.key !== key) trustCache = { key, trust: loadPublishedTrust(dirs) };
  return trustCache.trust;
}

export function recheckRun(runDir: string, opts: RecheckOptions = {}): RunResult {
  const run = runDir;
  let ne: readonly string[] | null = null;
  const fail = (detail: string): RunResult => ({ run, status: "FAIL", detail, reasons: [], notEvaluated: ne });
  try {
    const receipt = new Uint8Array(readFileSync(join(runDir, "receipt.cbor")));
    if (!existsSync(join(runDir, "evidence.json"))) return fail("evidence.json missing");
    const evidence = JSON.parse(readFileSync(join(runDir, "evidence.json"), "utf8")) as Evidence;
    const h = header(receipt);
    // 1. trust
    const signer = resolvePublishedSigner(trustFor(opts.trustDirs ?? DEFAULT_TRUST_DIRS), h.issuerId, h.keyVersion, h.timestamp);
    if (!signer.ok) return fail(signer.why);
    // 3. components (hashing first: a present component with another hash FAILS)
    const all = comps(evidence); const root = componentRoot(evidence, resolve(opts.components ?? DEFAULT_COMPONENTS), hex(sha256(receipt)));
    const absent: string[] = [], mismatch: string[] = [];
    for (const c of all) {
      const p = root === null ? null : join(root, c.artifact_path);
      if (p === null || !existsSync(p)) { absent.push(c.artifact_path); continue; }
      const b = new Uint8Array(readFileSync(p));
      if (hex(sha256(b)) !== c.artifact_sha256 || (c.byte_length !== undefined && c.byte_length !== b.length)) mismatch.push(c.artifact_path);
    }
    if (mismatch.length > 0) return fail(`component hash differs from its pin: ${mismatch.join(", ")}`);
    // 2. signature and bindings
    const readComponent = (path: string): Uint8Array | null => { if (root === null) return null; const p = join(root, path); return existsSync(p) ? new Uint8Array(readFileSync(p)) : null; };
    const v = verifyReceipt(receipt, signer.keyId, signer.bundle, evidence, h.timestamp, absent.length === 0 ? { readComponent } : {});
    ne = receiptNotEvaluated(receipt, signer.keyId, signer.bundle, h.timestamp);
    const onlyComponents = v.signatureValid && v.reasons.length > 0 && v.reasons.every((x) => x.startsWith("component"));
    if (!v.valid && !(absent.length > 0 && onlyComponents)) return fail(`receipt: signature ${v.signatureValid}, bindings ${v.bindingsVerified}; ${v.reasons.join("; ")}`);
    // 5. run-exit.json
    const rxPath = join(runDir, "run-exit.json");
    if (existsSync(rxPath)) {
      const rx = JSON.parse(readFileSync(rxPath, "utf8")) as { receiptSha256?: string; receiptContentHash?: string; counter?: string };
      const bad: string[] = [];
      if (rx.receiptSha256 !== hex(sha256(receipt))) bad.push("receiptSha256");
      if (rx.receiptContentHash !== undefined && rx.receiptContentHash !== hex(receiptContentHash(receipt))) bad.push("receiptContentHash");
      if (rx.counter !== undefined && rx.counter !== h.counter.toString()) bad.push("counter");
      if (bad.length > 0) return fail(`run-exit.json does not name this receipt (${bad.join(", ")})`);
    }
    // 4. corpora, by their own ids
    const reasons = new Set<IncompleteReason>(); const notes: string[] = [];
    const tests = (evidence.plan as unknown as { tests: { id: string; target: string; expected: string }[] }).tests;
    const corporaRoot = resolve(opts.corpora ?? DEFAULT_CORPORA); const index = indexCorpora(corporaRoot); const withheldList = readWithheldList(corporaRoot);
    const ids = [...new Set(tests.map((t) => /#([^/]+)\//.exec(t.target)?.[1] ?? ""))];
    if (ids.includes("")) return fail("a plan test names no corpus in its target");
    const rootsOk: string[] = [];
    for (const id of ids) {
      const dirName = index.get(id);
      if (dirName === undefined) { reasons.add("CORPUS_NOT_IN_RELEASE"); notes.push(`signature + bindings verified; corpus not in this release (${id})`); continue; }
      const dir = join(corporaRoot, dirName);
      const rec = parseRootRecord(readFileSync(join(dir, "ROOT-SHA256.txt"), "utf8"));
      let cc: ReturnType<typeof checkFrozenCorpusWithWithheld>;
      try { cc = checkFrozenCorpusWithWithheld(dir, dirName, withheldList, { expectedInputRoot: rec.inputRoot, expectedFreezeRoot: rec.freezeRoot }); }
      catch (e) { return fail(`corpus ${id}: ${e instanceof Error ? e.message : String(e)}`); }
      if (cc.status === "WITHHELD") { reasons.add("CORPUS_ARTIFACTS_WITHHELD"); notes.push(`corpus artifacts withheld (local environment identifiers); original commitments in WITHHELD-ARTIFACTS.tsv: ${cc.withheld.join(", ")}`); }
      if (cc.expectations === null) { notes.push(`plan expectations of ${id} NOT SHOWN`); continue; }
      const exps = new Map(((cc.expectations as { cases?: { caseId: string; expected: string }[] }).cases ?? []).map((e) => [e.caseId, e.expected]));
      const bad = tests.filter((t) => t.target.includes(`#${id}/`) && exps.get(t.id) !== t.expected).map((t) => t.id);
      if (bad.length > 0) return fail(`plan expectations differ from the frozen corpus ${id}: ${bad.join(",")}`);
      rootsOk.push(id);
    }
    if (absent.length > 0) { reasons.add("COMPONENTS_NOT_ON_HOST"); notes.push(`adapter components not on this host: ${all.length - absent.length}/${all.length} MATCH; NOT SHOWN: ${absent.join(", ")}`); }
    const base = `issuer ${h.issuerId}:${h.keyVersion} via ${signer.via} at ${h.timestamp}; ${rootsOk.length > 0 ? rootsOk.join(", ") + " roots ok; " : ""}${tests.length} tests; receipt sha256 ${hex(sha256(receipt)).slice(0, 16)}`;
    const head = absent.length > 0 ? "signature + bindings + derived judgment ok" : `signature + bindings + derived judgment + all ${all.length} components MATCH`;
    if (reasons.size > 0) return { run, status: "INCOMPLETE", detail: `${head}; ${notes.join("; ")}; ${base}`, reasons: [...reasons].sort(), notEvaluated: ne };
    return { run, status: "PASS", detail: `${head}; ${base}`, reasons: [], notEvaluated: ne };
  } catch (e) {
    return fail(`error: ${e instanceof Error ? e.message : String(e)}`);
  }
}

export function recheckAll(dirs: string | readonly string[] = DEFAULT_RESULTS_DIRS, opts: RecheckOptions = {}): RunResult[] {
  const list = typeof dirs === "string" ? [dirs] : dirs;
  return list.flatMap((d) => findRunDirs(resolve(d))).map((d) => recheckRun(d, opts));
}

// ------------------------------------------------------------------------------------------------------------------ output
/** VERIFY-NOT-EVALUATED-1: the table header. Column 3 (next to the verdict) names the axes that were not evaluated. */
export const TABLE_HEADER = "run | status | not evaluated | reason";
/** The not-evaluated cell: comma-separated axes, "none", or "-" when the receipt failed before the axes were known. */
export function notEvaluatedCell(r: Pick<RunResult, "notEvaluated">): string {
  return r.notEvaluated === null ? "-" : r.notEvaluated.length === 0 ? "none" : r.notEvaluated.join(",");
}
/** One table row: run | status | not evaluated | reasons: detail. */
export function formatRow(r: RunResult): string {
  return `${relative(process.cwd(), r.run) || r.run} | ${r.status} | ${notEvaluatedCell(r)} | ${r.reasons.length > 0 ? r.reasons.join(",") + ": " : ""}${r.detail}`;
}
/** The summary line: the unchanged count text, then how many receipts had each axis not evaluated (reporting only). */
export function summaryLine(res: readonly RunResult[]): string {
  const n = (s: Status): number => res.filter((r) => r.status === s).length;
  const axes = [...new Set(res.flatMap((r) => r.notEvaluated ?? []))];
  const ne = axes.length === 0 ? "none" : axes.map((a) => `${a} on ${res.filter((r) => (r.notEvaluated ?? []).includes(a)).length}`).join(", ");
  return `${res.length} receipt(s) checked: ${n("PASS")} PASS, ${n("INCOMPLETE")} INCOMPLETE, ${n("FAIL")} FAIL; not evaluated: ${ne} (offline verification passes no replay tracker or chain context)`;
}
// ------------------------------------------------------------------------------------------------------------------------ chain
export interface WithheldLinks { readonly streamId: string; readonly withheldCounters: readonly string[]; readonly statement: string }
export interface ChainResult { readonly streamId: string; readonly status: Status; readonly detail: string; readonly receipts: number; readonly linksVerified: number; readonly withheldLinks: number; readonly reasons: readonly IncompleteReason[] }

/** Published withheld-link records (*.withheld-links.json) of the trust folders. */
export function loadWithheldLinks(dirs: readonly string[] = DEFAULT_TRUST_DIRS): WithheldLinks[] {
  const out: WithheldLinks[] = [];
  for (const dir of dirs) {
    if (!existsSync(dir)) continue;
    for (const f of readdirSync(dir).sort().filter((x) => x.endsWith(".withheld-links.json"))) {
      const j = JSON.parse(readFileSync(join(dir, f), "utf8")) as { schema?: string; streamId?: unknown; withheldCounters?: unknown; statement?: unknown };
      if (j.schema !== "bb-withheld-links-1" || typeof j.streamId !== "string" || !Array.isArray(j.withheldCounters) || typeof j.statement !== "string") throw new Error(`${f}: not a bb-withheld-links-1 record`);
      out.push({ streamId: j.streamId, withheldCounters: j.withheldCounters.map(String), statement: j.statement });
    }
  }
  return out;
}

/** Checks every chained stream among the receipts of the given run folders (each distinct receipt once). */
export function checkChains(runDirs: readonly string[], trustDirs: readonly string[] = DEFAULT_TRUST_DIRS): ChainResult[] {
  const withheld = loadWithheldLinks(trustDirs);
  const streams = new Map<string, Map<string, { counter: bigint; prev: Uint8Array | null; content: string; sha: string; run: string }>>();
  for (const d of runDirs) {
    const b = new Uint8Array(readFileSync(join(d, "receipt.cbor")));
    let h: Header;
    try { h = header(b); } catch { continue; } // an unparsable receipt is already a FAIL of recheckRun
    if (h.prevHash === undefined || h.streamId === undefined) continue; // not a chained receipt
    const sha = hex(sha256(b)); const s = streams.get(h.streamId) ?? new Map(); streams.set(h.streamId, s);
    if (!s.has(sha)) s.set(sha, { counter: h.counter, prev: h.prevHash, content: hex(receiptContentHash(b)), sha, run: d });
  }
  const results: ChainResult[] = [];
  for (const [streamId, m] of [...streams.entries()].sort()) {
    const rs = [...m.values()].sort((a, b) => (a.counter < b.counter ? -1 : a.counter > b.counter ? 1 : 0));
    const listed = new Set(withheld.filter((w) => w.streamId === streamId).flatMap((w) => w.withheldCounters));
    const statements = [...new Set(withheld.filter((w) => w.streamId === streamId).map((w) => w.statement))];
    const fails: string[] = []; let linksVerified = 0, withheldLinks = 0; const gaps: string[] = [];
    const present = new Set(rs.map((r) => r.counter.toString()));
    for (const c of listed) if (present.has(c)) fails.push(`counter ${c} is listed as withheld but is published`);
    let expected = 1n; let prev: (typeof rs)[number] | null = null;
    for (const r of rs) {
      if (prev !== null && r.counter === prev.counter) { fails.push(`counter ${r.counter} appears twice`); continue; }
      const missing: string[] = []; for (let c = expected; c < r.counter; c++) missing.push(c.toString());
      if (missing.length > 0) {
        const unlisted = missing.filter((c) => !listed.has(c));
        if (unlisted.length > 0) fails.push(`counter(s) ${unlisted.join(",")} missing and not listed as withheld`);
        else { withheldLinks++; gaps.push(`withheld link before counter ${r.counter} (counter ${missing.join(",")} withheld; not reconstructed)`); }
      } else if (prev === null) {
        if (r.prev !== null) fails.push(`counter ${r.counter} is first but carries a prev_hash`);
      } else if (r.prev === null || hex(r.prev) !== prev.content) fails.push(`broken link: counter ${r.counter} prev_hash ${r.prev === null ? "null" : hex(r.prev).slice(0, 16)} is not the content hash ${prev.content.slice(0, 16)} of counter ${prev.counter}`);
      else linksVerified++;
      prev = r; expected = r.counter + 1n;
    }
    const base = `${rs.length} distinct receipts (counters ${rs.map((r) => r.counter.toString()).join(",")}), ${linksVerified} links verified`;
    if (fails.length > 0) results.push({ streamId, status: "FAIL", detail: `${base}; ${fails.join("; ")}`, receipts: rs.length, linksVerified, withheldLinks, reasons: [] });
    else if (withheldLinks > 0) results.push({ streamId, status: "INCOMPLETE", detail: `${base}; ${withheldLinks} withheld link: ${gaps.join("; ")}. ${statements.join(" ")}`, receipts: rs.length, linksVerified, withheldLinks, reasons: ["WITHHELD_LINK"] });
    else results.push({ streamId, status: "PASS", detail: base, receipts: rs.length, linksVerified, withheldLinks, reasons: [] });
  }
  return results;
}

/** Exit code: 1 on any FAIL, an INCOMPLETE without a registered reason, or nothing checked; 3 on any INCOMPLETE; else 0. */
export function exitCode(rows: readonly { status: Status; reasons: readonly string[] }[]): number {
  if (rows.length === 0) return 1;
  if (rows.some((r) => r.status === "FAIL")) return 1;
  if (rows.some((r) => r.status === "INCOMPLETE" && (r.reasons.length === 0 || r.reasons.some((x) => !(INCOMPLETE_REASONS as readonly string[]).includes(x))))) return 1;
  return rows.some((r) => r.status === "INCOMPLETE") ? 3 : 0;
}

/** The command line (also used by the bb-recheck bin, bin/bb-recheck.mjs). Prints the rows; returns the exit code. */
export function main(args: readonly string[]): number {
  const valued = new Set(["--components", "--corpora", "--trust"]);
  const flag = (n: string): string | undefined => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
  const trustDirs = args.flatMap((a, i) => (a === "--trust" && args[i + 1] !== undefined ? [resolve(args[i + 1] as string)] : []));
  const dirs = args.filter((a, i) => !a.startsWith("--") && (i === 0 || !valued.has(args[i - 1] as string)));
  const opts: RecheckOptions = { components: flag("--components"), corpora: flag("--corpora"), trustDirs: trustDirs.length > 0 ? trustDirs : undefined };
  const runDirs = (dirs.length > 0 ? dirs : DEFAULT_RESULTS_DIRS).flatMap((d) => findRunDirs(resolve(d)));
  const chains = checkChains(runDirs, opts.trustDirs ?? DEFAULT_TRUST_DIRS);
  const rows: { status: Status; reasons: readonly string[] }[] = [];
  if (!args.includes("--chain")) {
    const res = runDirs.map((d) => recheckRun(d, opts));
    console.log(TABLE_HEADER);
    for (const r of res) console.log(formatRow(r));
    console.log(summaryLine(res));
    rows.push(...res);
  }
  for (const c of chains) console.log(`CHAIN ${c.streamId} | ${c.status} | ${c.reasons.length > 0 ? c.reasons.join(",") + ": " : ""}${c.detail}`);
  if (args.includes("--chain") && chains.length === 0) { console.log("CHAIN | FAIL | no chained receipts found"); return 1; }
  rows.push(...chains);
  return exitCode(rows);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) process.exit(main(process.argv.slice(2)));
