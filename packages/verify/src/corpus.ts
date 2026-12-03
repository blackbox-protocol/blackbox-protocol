// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. CORPUS-FREEZE: hash-frozen test corpora, read-only to adapters.
//
// A frozen corpus directory holds data files, a canonical MANIFEST.tsv and ROOT-SHA256.txt.
//   MANIFEST.tsv  = UTF-8 "BBP-CORPUS-MANIFEST v1\n" then "path\tsize\tsha256\n" per data file, ordinal byte order
//                   of the UTF-8 path; sha256 is lower-case hex. Paths are relative, "/"-separated.
//   input root    = SHA-256 of the MANIFEST.tsv bytes.
//   EXPECTATIONS.json is the pre-registered expectation registry. It is NOT in the manifest; it is hashed separately,
//                   so registering an expectation later never changes the input root.
//   freeze root   = SHA-256 of "BBP-CORPUS-FREEZE v1\ninput\t<input root>\nexpectations\t<expectations sha256>\n".
// loadFrozenCorpus() re-hashes every file, fails closed on any difference from the recorded MANIFEST.tsv and
// ROOT-SHA256.txt (missing, extra, changed, digest mismatch) and, when the caller passes pinned roots, on any
// difference from those; it returns deep-frozen data and defensive byte copies. Adapters get no write path.
// Without pinned roots a consistent rewrite of data, manifest and root file is NOT detected: graders pin the roots.
import { readdirSync, readFileSync, lstatSync } from "node:fs";
import { join } from "node:path";
import { sha256 } from "@blackbox/core";

export const CORPUS_MANIFEST_HEADER = "BBP-CORPUS-MANIFEST v1\n";
export const CORPUS_FREEZE_HEADER = "BBP-CORPUS-FREEZE v1\n";
/** Files of a frozen corpus directory that are not data (never in MANIFEST.tsv). */
export const CORPUS_NON_DATA_FILES: readonly string[] = Object.freeze(["MANIFEST.tsv", "ROOT-SHA256.txt", "EXPECTATIONS.json", "README.md"]);

export class CorpusIntegrityError extends Error {
  constructor(detail: string) { super(`CORPUS_INTEGRITY: ${detail}`); this.name = "CorpusIntegrityError"; }
}

export interface CorpusManifestEntry { readonly path: string; readonly size: number; readonly sha256: string; }

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
export const sha256Hex = (b: Uint8Array): string => hex(sha256(b));

function compareUtf8(a: string, b: string): number { return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")); }

/** Lists data files (relative "/" paths). Rejects symlinks and other non-regular entries. */
export function listCorpusDataFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (rel: string): void => {
    for (const name of readdirSync(join(dir, rel))) {
      const r = rel === "" ? name : `${rel}/${name}`;
      const st = lstatSync(join(dir, r));
      if (st.isSymbolicLink()) throw new CorpusIntegrityError(`symlink not allowed: ${r}`);
      if (st.isDirectory()) { walk(r); continue; }
      if (!st.isFile()) throw new CorpusIntegrityError(`not a regular file: ${r}`);
      if (rel === "" && CORPUS_NON_DATA_FILES.includes(name)) continue;
      out.push(r);
    }
  };
  walk("");
  return out.sort(compareUtf8);
}

export function computeCorpusManifest(dir: string): CorpusManifestEntry[] {
  return listCorpusDataFiles(dir).map((p) => {
    const b = readFileSync(join(dir, p));
    return { path: p, size: b.length, sha256: sha256Hex(b) };
  });
}

export function corpusManifestBytes(entries: readonly CorpusManifestEntry[]): Uint8Array {
  const sorted = [...entries].sort((x, y) => compareUtf8(x.path, y.path));
  let s = CORPUS_MANIFEST_HEADER;
  for (const e of sorted) {
    if (/[\t\n\r\\]/.test(e.path) || e.path.startsWith("/") || e.path.split("/").includes("..")) throw new CorpusIntegrityError(`unsafe path: ${e.path}`);
    s += `${e.path}\t${e.size}\t${e.sha256}\n`;
  }
  return utf8(s);
}

export function corpusFreezeRoot(inputRoot: string, expectationsSha256: string): string {
  return sha256Hex(utf8(`${CORPUS_FREEZE_HEADER}input\t${inputRoot}\nexpectations\t${expectationsSha256}\n`));
}

export interface CorpusRootRecord { readonly inputRoot: string; readonly expectationsSha256: string; readonly freezeRoot: string; }

export function formatRootRecord(r: CorpusRootRecord): string {
  return `input-root\t${r.inputRoot}\nexpectations-sha256\t${r.expectationsSha256}\nfreeze-root\t${r.freezeRoot}\n`;
}

export function parseRootRecord(text: string): CorpusRootRecord {
  const m = /^input-root\t([0-9a-f]{64})\nexpectations-sha256\t([0-9a-f]{64})\nfreeze-root\t([0-9a-f]{64})\n$/.exec(text);
  if (m === null) throw new CorpusIntegrityError("ROOT-SHA256.txt is malformed");
  return { inputRoot: m[1]!, expectationsSha256: m[2]!, freezeRoot: m[3]! };
}

/** Recursively freezes plain JSON data. */
export function deepFreeze<T>(v: T): T {
  if (v !== null && typeof v === "object" && !Object.isFrozen(v)) {
    for (const k of Object.keys(v as object)) deepFreeze((v as Record<string, unknown>)[k]);
    Object.freeze(v);
  }
  return v;
}

export interface FrozenCorpus {
  readonly dir: string;
  readonly root: CorpusRootRecord;
  readonly manifest: readonly CorpusManifestEntry[];
  /** Parsed, deep-frozen JSON of a data file (e.g. "CORPUS.json"). */
  json(path: string): unknown;
  /** Parsed, deep-frozen EXPECTATIONS.json. */
  readonly expectations: unknown;
  /** A fresh copy of a data file's bytes; changing the copy never changes the corpus. */
  bytes(path: string): Uint8Array;
}

export interface LoadFrozenCorpusOptions {
  /** Pinned freeze root (lower-case hex). Without it, a directory whose MANIFEST.tsv and ROOT-SHA256.txt were both
   *  rewritten to match altered files is internally consistent and loads; callers that grade must pass it. */
  readonly expectedFreezeRoot?: string;
  /** Pinned input root (lower-case hex); checked the same way. */
  readonly expectedInputRoot?: string;
}

/**
 * Verifies the whole directory against MANIFEST.tsv and ROOT-SHA256.txt and, when given, against pinned roots;
 * throws CorpusIntegrityError on any difference from them.
 */
export function loadFrozenCorpus(dir: string, options: LoadFrozenCorpusOptions = {}): FrozenCorpus {
  let recorded: Buffer; let rootText: string; let expBytes: Buffer;
  try {
    recorded = readFileSync(join(dir, "MANIFEST.tsv"));
    rootText = readFileSync(join(dir, "ROOT-SHA256.txt"), "utf8");
    expBytes = readFileSync(join(dir, "EXPECTATIONS.json"));
  } catch (e) { throw new CorpusIntegrityError(`missing freeze file: ${(e as Error).message}`); }
  const root = parseRootRecord(rootText);
  const entries = computeCorpusManifest(dir);
  const actual = corpusManifestBytes(entries);
  if (Buffer.compare(Buffer.from(actual), recorded) !== 0) {
    const rec = new Map(recorded.toString("utf8").split("\n").slice(1).filter((l) => l !== "").map((l) => [l.split("\t")[0]!, l] as const));
    const act = new Map(entries.map((e) => [e.path, `${e.path}\t${e.size}\t${e.sha256}`] as const));
    const diffs: string[] = [];
    for (const [p, l] of act) if (!rec.has(p)) diffs.push(`extra:${p}`); else if (rec.get(p) !== l) diffs.push(`changed:${p}`);
    for (const p of rec.keys()) if (!act.has(p)) diffs.push(`missing:${p}`);
    throw new CorpusIntegrityError(`manifest differs (${diffs.join(", ") || "header or order"})`);
  }
  if (sha256Hex(actual) !== root.inputRoot) throw new CorpusIntegrityError("input root differs from ROOT-SHA256.txt");
  const expSha = sha256Hex(expBytes);
  if (expSha !== root.expectationsSha256) throw new CorpusIntegrityError("EXPECTATIONS.json differs from ROOT-SHA256.txt");
  if (corpusFreezeRoot(root.inputRoot, expSha) !== root.freezeRoot) throw new CorpusIntegrityError("freeze root differs");
  if (options.expectedInputRoot !== undefined && options.expectedInputRoot !== root.inputRoot) throw new CorpusIntegrityError("input root differs from the pinned input root");
  if (options.expectedFreezeRoot !== undefined && options.expectedFreezeRoot !== root.freezeRoot) throw new CorpusIntegrityError("freeze root differs from the pinned freeze root");
  const data = new Map<string, Uint8Array>();
  for (const e of entries) data.set(e.path, new Uint8Array(readFileSync(join(dir, e.path))));
  const jsonCache = new Map<string, unknown>();
  const expectations = deepFreeze(JSON.parse(expBytes.toString("utf8")) as unknown);
  const corpus: FrozenCorpus = {
    dir, root: deepFreeze({ ...root }), manifest: deepFreeze(entries.map((e) => ({ ...e }))), expectations,
    bytes(p: string): Uint8Array {
      const b = data.get(p);
      if (b === undefined) throw new CorpusIntegrityError(`not a data file: ${p}`);
      return new Uint8Array(b);
    },
    json(p: string): unknown {
      if (!jsonCache.has(p)) jsonCache.set(p, deepFreeze(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(corpus.bytes(p))) as unknown));
      return jsonCache.get(p);
    },
  };
  return Object.freeze(corpus);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Withheld artifacts (items/launch/export28/REGISTRATION-5-WITHHOLD-LOCAL-PATHS.md, Chair 1 Dec). loadFrozenCorpus above is unchanged and
// strict. WITHHELD-ARTIFACTS.tsv (at the corpora root) lists files withheld from a public copy, each with the size and SHA-256 that the
// corpus commitments (MANIFEST.tsv, or ROOT-SHA256.txt for EXPECTATIONS.json) record. A missing file is acceptable ONLY if it is listed
// there with exactly the committed size and digest; every present file is still re-hashed; the roots are still checked.
export const WITHHELD_LIST_FILE = "WITHHELD-ARTIFACTS.tsv";
export interface WithheldEntry { readonly path: string; readonly size: number; readonly sha256: string; readonly reason: string }
/** Reads <corporaRoot>/WITHHELD-ARTIFACTS.tsv; keys are "<corpus dir>/<path>". No file means nothing is withheld. */
export function readWithheldList(corporaRoot: string): Map<string, WithheldEntry> {
  let text: string;
  try { text = readFileSync(join(corporaRoot, WITHHELD_LIST_FILE), "utf8"); } catch { return new Map(); }
  const lines = text.split("\n").filter((l) => l !== "");
  if (lines[0] !== "BBP-WITHHELD-ARTIFACTS v1") throw new CorpusIntegrityError(`${WITHHELD_LIST_FILE} has no BBP-WITHHELD-ARTIFACTS v1 header`);
  const m = new Map<string, WithheldEntry>();
  for (const l of lines.slice(1)) {
    const [p, size, sha, reason] = l.split("\t");
    if (p === undefined || size === undefined || sha === undefined || !/^\d+$/.test(size) || !/^[0-9a-f]{64}$/.test(sha)) throw new CorpusIntegrityError(`${WITHHELD_LIST_FILE}: malformed line`);
    m.set(p, { path: p, size: Number(size), sha256: sha, reason: reason ?? "" });
  }
  return m;
}
export interface WithheldCorpusCheck { readonly status: "OK" | "WITHHELD"; readonly withheld: readonly string[]; readonly root: CorpusRootRecord; readonly expectations: unknown }
/** Verifies a corpus copy that may lack listed withheld files. Throws CorpusIntegrityError on any other difference. */
export function checkFrozenCorpusWithWithheld(dir: string, corpusDirName: string, withheldList: ReadonlyMap<string, WithheldEntry>, options: LoadFrozenCorpusOptions = {}): WithheldCorpusCheck {
  let recorded: Buffer; let rootText: string;
  try { recorded = readFileSync(join(dir, "MANIFEST.tsv")); rootText = readFileSync(join(dir, "ROOT-SHA256.txt"), "utf8"); }
  catch (e) { throw new CorpusIntegrityError(`missing freeze file: ${(e as Error).message}`); }
  const root = parseRootRecord(rootText);
  if (sha256Hex(new Uint8Array(recorded)) !== root.inputRoot) throw new CorpusIntegrityError("input root differs from ROOT-SHA256.txt");
  if (corpusFreezeRoot(root.inputRoot, root.expectationsSha256) !== root.freezeRoot) throw new CorpusIntegrityError("freeze root differs");
  if (options.expectedInputRoot !== undefined && options.expectedInputRoot !== root.inputRoot) throw new CorpusIntegrityError("input root differs from the pinned input root");
  if (options.expectedFreezeRoot !== undefined && options.expectedFreezeRoot !== root.freezeRoot) throw new CorpusIntegrityError("freeze root differs from the pinned freeze root");
  const withheld: string[] = [];
  const listed = (p: string, size: number, sha: string): boolean => { const w = withheldList.get(`${corpusDirName}/${p}`); return w !== undefined && w.size === size && w.sha256 === sha; };
  const rec = recorded.toString("utf8").split("\n").slice(1).filter((l) => l !== "").map((l) => { const [p, s, h] = l.split("\t"); return { path: p as string, size: Number(s), sha256: h as string }; });
  const present = new Map(computeCorpusManifest(dir).map((e) => [e.path, e] as const));
  for (const r of rec) {
    const a = present.get(r.path);
    if (a === undefined) { if (!listed(r.path, r.size, r.sha256)) throw new CorpusIntegrityError(`missing:${r.path} (not listed as withheld with its committed digest)`); withheld.push(r.path); continue; }
    if (a.size !== r.size || a.sha256 !== r.sha256) throw new CorpusIntegrityError(`changed:${r.path}`);
  }
  for (const p of present.keys()) if (!rec.some((r) => r.path === p)) throw new CorpusIntegrityError(`extra:${p}`);
  let expectations: unknown = null;
  let expBytes: Buffer | null = null;
  try { expBytes = readFileSync(join(dir, "EXPECTATIONS.json")); } catch { expBytes = null; }
  if (expBytes === null) {
    const w = withheldList.get(`${corpusDirName}/EXPECTATIONS.json`);
    if (w === undefined || w.sha256 !== root.expectationsSha256) throw new CorpusIntegrityError("EXPECTATIONS.json missing and not listed as withheld with its committed digest");
    withheld.push("EXPECTATIONS.json");
  } else {
    if (sha256Hex(new Uint8Array(expBytes)) !== root.expectationsSha256) throw new CorpusIntegrityError("EXPECTATIONS.json differs from ROOT-SHA256.txt");
    expectations = deepFreeze(JSON.parse(expBytes.toString("utf8")) as unknown);
  }
  return { status: withheld.length === 0 ? "OK" : "WITHHELD", withheld, root: deepFreeze({ ...root }), expectations };
}
