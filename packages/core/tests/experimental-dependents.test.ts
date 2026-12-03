// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// Blackbox 45's experimental kill-proof (28 Nov 2026): "experimental" is a promise of no stability, so no shipped source outside
// core may import an EXPERIMENTAL core export, except the declared, dated exceptions below. A new dependency turns this row red
// until it is declared here (with a reason) or the export is promoted / moved. Read from api/core-api.json (the classification)
// and from the import statements of packages/*/src and packages/connectors/*/src (imports from @blackbox/core[/subpath] or from a
// relative path into core/src). Names are matched as IMPORTED from core, not by spelling, so a package's own same-named
// constant does not count.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, existsSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const CORE = join(dirname(fileURLToPath(import.meta.url)), "..");
const ROOT = join(CORE, "..", "..");
const manifest = JSON.parse(readFileSync(join(CORE, "api", "core-api.json"), "utf8")) as {
  exports: Record<string, ReadonlyArray<{ name: string; stability: string }>>;
};
const EXPERIMENTAL = new Set(Object.values(manifest.exports).flatMap((l) => l.filter((e) => e.stability === "experimental").map((e) => e.name)));

/** Declared exceptions, 28 Nov 2026 (operator with Blackbox 45). Each is "<file>: <name>". */
const DECLARED = new Set([
  // gate: post-quantum is conditional, so ./ml-dsa stays experimental; the gate pins its own ML-DSA verifier (C2-CHAIR-B, held).
  "packages/gate/src/gate.ts: ML_DSA_44_ALG", "packages/gate/src/gate.ts: ML_DSA_65_ALG", "packages/gate/src/gate.ts: ML_DSA_87_ALG",
  "packages/gate/src/gate.ts: ML_DSA_SIZES", "packages/gate/src/gate.ts: MlDsaVerifier", "packages/gate/src/gate.ts: MlDsaVerificationContext",
  // gate: replay-tracker capture with no sanctioned non-public route yet ("@blackbox/core/internal" must not resolve, S8-28 s5).
  // Settled with Blackbox 45 (29 Nov): kept as a dated exception. Approval is by object identity (WeakMap), so the function alone
  // impersonates nothing; both captured functions are closures over construction-time state (no `this` reads), so an approved
  // tracker cannot be redirected after approval. A real inversion (moving the gate's pinning into core) waits for C2-CHAIR-B.
  // versionRangeProblem: STABLE since 29 Nov.
  "packages/gate/src/gate.ts: capturedReplayAttempt", "packages/gate/src/gate.ts: capturedFileBackedReplayAttempt",
  // pqsig: the ML-DSA receipt profile itself.
  "packages/pqsig/src/receipts.ts: ML_DSA_SIZES", "packages/pqsig/src/receipts.ts: MlDsaVerifier",
  "packages/pqsig/src/receipts.ts: MlDsaVerificationContext", "packages/pqsig/src/receipts.ts: issueMlDsaAttestation",
  // referee (private package): its C7 stage hashes the receipt envelope (its registry stages use core's internal entry instead).
  "packages/referee/src/c7.ts: receiptEnvelopeHash",
]);

const IMPORT = /import\s+(type\s+)?\{([^}]*)\}\s*from\s*["']([^"']+)["']/g;
const fromCore = (spec: string): boolean => /^@blackbox\/core(\/|$)/.test(spec) || /(^|\/)core\/src\//.test(spec);
function srcFiles(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out;
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) srcFiles(p, out); else if (/\.(ts|mts|mjs|js)$/.test(n)) out.push(p);
  }
  return out;
}

test("EXPERIMENTAL-DEPENDENTS shipped source outside core imports no experimental core export beyond the declared exceptions", () => {
  assert.ok(EXPERIMENTAL.size >= 30, "the classification was read");
  const pkgs = readdirSync(join(ROOT, "packages")).filter((p) => p !== "core" && p !== "connectors").map((p) => join(ROOT, "packages", p, "src"));
  const conns = readdirSync(join(ROOT, "packages", "connectors")).map((c) => join(ROOT, "packages", "connectors", c, "src"));
  const found = new Set<string>();
  for (const f of [...pkgs, ...conns].flatMap((d) => srcFiles(d))) {
    const text = readFileSync(f, "utf8");
    const rel = f.slice(ROOT.length + 1).replace(/\\/g, "/");
    for (const m of text.matchAll(IMPORT)) {
      if (!fromCore(m[3] as string)) continue;
      for (const raw of (m[2] as string).split(",")) {
        const name = raw.trim().replace(/^type\s+/, "").split(/\s+as\s+/)[0]?.trim() ?? "";
        if (name !== "" && EXPERIMENTAL.has(name)) found.add(`${rel}: ${name}`);
      }
    }
  }
  const undeclared = [...found].filter((x) => !DECLARED.has(x)).sort();
  const stale = [...DECLARED].filter((x) => !found.has(x)).sort();
  assert.deepEqual(undeclared, [], `undeclared experimental dependency: ${undeclared.join("; ")}`);
  assert.deepEqual(stale, [], `declared exception no longer needed (remove it): ${stale.join("; ")}`);
});
