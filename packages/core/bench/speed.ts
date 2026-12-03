// SPDX-License-Identifier: Apache-2.0
// Receipt speed numbers (OVERNIGHT-5, #32). One process, one machine: how many receipts per second can be issued and checked.
// Run from the workspace:  node --experimental-strip-types packages/core/bench/speed.ts [rounds] [per-round]
// Or bundle it to one file (esbuild, platform node, format cjs) and run it on another machine with only Node installed.
// Prints one JSON object. Throwaway keys only. The numbers depend on the machine, the Node version and what else is running.
import * as os from "node:os";
import { serializeKeyId, verifyAttestation } from "../src/index.ts";
import type { TrustAnchorBundle } from "../src/index.ts";
import { KEY, makeIssuers, payload } from "./speed-issue.ts"; // S8-28 Part C: the issuers, each in its documented constant stream

const rounds = Number(process.argv[2] ?? 7), per = Number(process.argv[3] ?? 300);
const bundleWith = (pk: Uint8Array): TrustAnchorBundle => ({ bundleVersion: 0, authorizedIssuers: [KEY], publicKeysByKeyId: new Map([[serializeKeyId(KEY), pk]]), revokedKeyIds: new Set<string>() });

const { edPk, esPk, edIssue, esIssue } = makeIssuers();
const edB = bundleWith(edPk), esB = bundleWith(esPk);
const ctx = { currentTimestamp: "2026-06-01T00:00:00Z" };
const edReceipts = Array.from({ length: per }, (_, i) => edIssue(i + 1));
const esReceipts = Array.from({ length: per }, (_, i) => esIssue(i + 1));

function median(a: number[]): number { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]!; }
function measure(name: string, f: (i: number) => void): { name: string; opsPerSecMedian: number; opsPerSecMin: number; opsPerSecMax: number; microsecondsPerOpMedian: number } {
  for (let i = 0; i < Math.min(50, per); i++) f(i); // warm-up
  const rates: number[] = [];
  for (let r = 0; r < rounds; r++) {
    const t0 = process.hrtime.bigint();
    for (let i = 0; i < per; i++) f(i);
    const dt = Number(process.hrtime.bigint() - t0) / 1e9;
    rates.push(per / dt);
  }
  const m = median(rates);
  return { name, opsPerSecMedian: Math.round(m), opsPerSecMin: Math.round(Math.min(...rates)), opsPerSecMax: Math.round(Math.max(...rates)), microsecondsPerOpMedian: Math.round(1e6 / m) };
}

let sink = 0;
const results = [
  measure("issue Ed25519 receipt", (i) => { sink += edIssue(i + 1000).length; }),
  measure("verify Ed25519 receipt (all axes)", (i) => { if (!verifyAttestation(edReceipts[i]!, KEY, edB, ctx).composite) throw new Error("verify failed"); }),
  measure("issue ES256 receipt", (i) => { sink += esIssue(i + 1000).length; }),
  measure("verify ES256 receipt (all axes)", (i) => { if (!verifyAttestation(esReceipts[i]!, KEY, esB, ctx).composite) throw new Error("verify failed"); }),
];
const cpus = os.cpus();
process.stdout.write(JSON.stringify({
  what: "receipt speed, one process", node: process.version, platform: process.platform + " " + os.release(), arch: process.arch,
  cpuModel: cpus[0]?.model ?? "unknown", cpuCount: cpus.length, totalMemMB: Math.round(os.totalmem() / 1048576),
  rounds, perRound: per, payloadBytes: payload.length, receiptBytesEd25519: edReceipts[0]!.length, receiptBytesEs256: esReceipts[0]!.length,
  results, sink: sink > 0,
}, null, 1) + "\n");
