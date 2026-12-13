// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Command-line check of the signed publication manifest (Chair ruling GAP-AUDIT G7, 2 Dec 2026).
// The TEST keys that sign result receipts are public, so only the Owner's publication signature shows who published a release.
// This command:
//   1. requires --fingerprint: the SHA-256 of the publication public key, obtained from the Owner's separate announcement (an
//      independently authenticated channel), never from the release files themselves; without it the command refuses (exit 2);
//   2. verifies the Ed25519 signature over "BB-PUBLICATION-MANIFEST-SIG-1" || 0x00 || manifest bytes (verifyPublicationManifest);
//   3. with --export <dir>: recomputes the export manifest of that directory (one line "<sha256>  ./<path>" per file, `.git` excluded,
//      paths sorted by their UTF-8 bytes, LF; the README's find | sort | sha256sum command gives the same bytes) and requires its
//      SHA-256 to equal release.exportManifestSha256, and every results[].receiptSha256 to be the SHA-256 of a receipt.cbor there.
// usage: node --experimental-strip-types src/verify-publication.ts <publication-manifest.json> <publication-manifest.sig>
//        <publication-key.pub.hex> --fingerprint <hex> [--export <dir>]
// Exit: 0 every check passes; 1 any check fails; 2 usage (including a missing --fingerprint).
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@blackbox/core";
import { verifyPublicationManifest } from "./publication-manifest.ts";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** The export manifest text of a directory, in the signed format (see the header). */
export function exportManifestText(dir: string): string {
  const files: string[] = [];
  const walk = (d: string, rel: string): void => {
    for (const e of readdirSync(d)) {
      if (rel === "" && e === ".git") continue;
      const p = join(d, e), r = rel ? `${rel}/${e}` : e;
      if (statSync(p).isDirectory()) walk(p, r); else files.push(r);
    }
  };
  walk(dir, "");
  const paths = files.map((f) => `./${f}`).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  return paths.map((p) => `${hex(sha256(new Uint8Array(readFileSync(join(dir, p.slice(2))))))}  ${p}`).join("\n") + "\n";
}

export interface VerifyPublicationResult { readonly code: 0 | 1 | 2; readonly lines: readonly string[] }

/** Runs the check on command-line arguments; never exits the process (the CLI wrapper below does). */
export function runVerifyPublication(argv: readonly string[]): VerifyPublicationResult {
  const pos: string[] = []; let fingerprint: string | undefined; let exportDir: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--fingerprint") fingerprint = argv[++i];
    else if (a === "--export") exportDir = argv[++i];
    else pos.push(a);
  }
  const usage = "usage: verify-publication.ts <publication-manifest.json> <publication-manifest.sig> <publication-key.pub.hex> --fingerprint <hex> [--export <dir>]";
  if (pos.length !== 3) return { code: 2, lines: [usage] };
  if (fingerprint === undefined || !/^[0-9a-fA-F]{64}$/.test(fingerprint)) {
    return { code: 2, lines: ["refused: --fingerprint <64 hex digits> is required. Take it from the Owner's separate announcement of the publication key, not from the release files.", usage] };
  }
  if (exportDir !== undefined && !existsSync(exportDir)) return { code: 2, lines: [`refused: --export ${exportDir} does not exist`] };
  const [mf, sf, kf] = pos as [string, string, string];
  for (const f of [mf, sf, kf]) if (!existsSync(f)) return { code: 2, lines: [`refused: ${f} does not exist`] };
  const manifest = new Uint8Array(readFileSync(mf));
  const sig = new Uint8Array(readFileSync(sf));
  const keyHex = readFileSync(kf, "utf8").trim();
  if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) return { code: 1, lines: ["FAIL | public key file is not 64 hex digits (a 32-byte Ed25519 key)"] };
  const lines: string[] = []; let fail = 0;
  const r = verifyPublicationManifest(manifest, sig, new Uint8Array(Buffer.from(keyHex, "hex")), fingerprint);
  lines.push(`${r.ok ? "PASS" : "FAIL"} | signature and fingerprint | ${r.ok ? `key fingerprint ${r.keyFingerprint}` : r.reason} | manifest sha256 ${r.manifestSha256}`);
  if (!r.ok) fail++;
  // v1.0.1: a manifest that names its publication key fingerprint must name the one given and the one the key hashes to.
  // (v1.0.0 manifests do not carry the field; then this line says so and nothing is failed.)
  let named: string | undefined;
  try { named = (JSON.parse(Buffer.from(manifest).toString("utf8")) as { publicationKey?: { fingerprintSha256?: unknown } }).publicationKey?.fingerprintSha256 as string | undefined; } catch { named = undefined; }
  if (named === undefined) lines.push("INFO | manifest key fingerprint | this manifest does not name its key fingerprint (v1.0.0 format); the key is checked against --fingerprint only");
  else {
    const okNamed = typeof named === "string" && named.toLowerCase() === fingerprint.toLowerCase() && named.toLowerCase() === r.keyFingerprint;
    lines.push(`${okNamed ? "PASS" : "FAIL"} | manifest key fingerprint | manifest names ${String(named)}`);
    if (!okNamed) fail++;
  }
  if (exportDir !== undefined) {
    let m: { release?: { exportManifestSha256?: string }; results?: { run?: string; receiptSha256?: string }[] };
    try { m = JSON.parse(Buffer.from(manifest).toString("utf8")); } catch { return { code: 1, lines: [...lines, "FAIL | manifest is not JSON"] }; }
    const want = m.release?.exportManifestSha256;
    const got = hex(sha256(new TextEncoder().encode(exportManifestText(exportDir))));
    const okExport = typeof want === "string" && want === got;
    lines.push(`${okExport ? "PASS" : "FAIL"} | export manifest | recomputed ${got}; manifest names ${want ?? "(none)"}`);
    if (!okExport) fail++;
    const receipts = new Set<string>();
    const walk = (d: string): void => { for (const e of readdirSync(d)) { if (e === ".git" || e === "node_modules") continue; const p = join(d, e); if (statSync(p).isDirectory()) walk(p); else if (e === "receipt.cbor") receipts.add(hex(sha256(new Uint8Array(readFileSync(p))))); } };
    walk(exportDir);
    const listed = m.results ?? [];
    const missing = listed.filter((x) => typeof x.receiptSha256 !== "string" || !receipts.has(x.receiptSha256));
    lines.push(`${missing.length === 0 && listed.length > 0 ? "PASS" : "FAIL"} | result receipts | ${listed.length - missing.length} of ${listed.length} listed receipts found by SHA-256${missing.length ? `; missing: ${missing.map((x) => x.run ?? x.receiptSha256).join(", ")}` : ""}`);
    if (missing.length > 0 || listed.length === 0) fail++;
  }
  lines.push(fail === 0 ? "VALID: every check passed" : `INVALID: ${fail} check(s) failed`);
  return { code: fail === 0 ? 0 : 1, lines };
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const r = runVerifyPublication(process.argv.slice(2));
  for (const l of r.lines) (r.code === 2 ? console.error : console.log)(l);
  process.exit(r.code);
}
