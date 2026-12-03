// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. LF8 shared adapter glue: argument handling, context, the result line (bb-eu-adapter-result-3).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export function loadCase() {
  const [dir, corpusId, caseId, rel] = process.argv.slice(2);
  if (!dir || !corpusId || !caseId || !rel) throw new Error("usage: <adapter> <corpusDir> <corpusId> <caseId> <input>");
  const raw = readFileSync(join(dir, rel));
  const ctx = JSON.parse(readFileSync(join(dir, "context.json"), "utf8"));
  const iacaDer = Buffer.from(ctx.iacaPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
  return { dir, corpusId, caseId, raw, inputSha256: createHash("sha256").update(raw).digest("hex"), issuerSigned: Buffer.from(raw.toString("ascii").trim(), "base64url"), ctx, iacaDer,
    trustAnchorSha256: createHash("sha256").update(iacaDer).digest("hex") };
}
const chainOf = (e) => { const out = []; let x = e; for (let i = 0; x && i < 6; i++) { out.push({ name: x?.constructor?.name ?? typeof x, message: String(x?.message ?? x).slice(0, 300), code: x?.code ?? null }); x = x?.cause; } return out; };
export function emit(c, { adapterId, library, version, verdict, error, throughLibrary, libraryErrorClass, adapterFault = false, callbackFaults = [], passed, extra = {} }) {
  const line = { schema: "bb-eu-adapter-result-3", adapterId, library: { name: library, version }, corpusId: c.corpusId, caseId: c.caseId, inputSha256: c.inputSha256, verdict,
    rejection: verdict === "REJECT" ? { errorClass: error?.constructor?.name ?? "Error", libraryErrorClass, throughLibrary, adapterFault, causeChain: chainOf(error) } : null,
    callbackFaults, configuration: { passed }, ...extra };
  process.stdout.write(JSON.stringify(line) + "\n");
}
// minimal CBOR head/encoders for the DeviceResponse wrapper only (the IssuerSigned bytes are embedded unchanged)
const head = (major, n) => { if (n < 24) return Buffer.from([(major << 5) | n]); if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; };
export const cborText = (s) => { const b = Buffer.from(s, "utf8"); return Buffer.concat([head(3, b.length), b]); };
export const cborUint = (n) => head(0, n);
export const cborMap = (pairs) => Buffer.concat([head(5, pairs.length), ...pairs.flat()]);
export const cborArray = (items) => Buffer.concat([head(4, items.length), ...items]);
