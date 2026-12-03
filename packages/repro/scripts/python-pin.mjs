// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. B12 fix (items/launch/ci14/B12-FIX-REGISTRATION.md): the fail-closed check of the receipt-pinned Python
// file. The published Python receipts pin `py/venv/lib/python3.13/site-packages/sd_jwt/verifier.py` by sha256 and byte length. After the
// exact-pin install, the installed verifier.py (found inside the venv on any OS) must equal that pin; a missing or different file fails.
// usage: node scripts/python-pin.mjs [<venv-dir>]   (exit 0 = match; 1 = no match or not found)
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const PIN_PATH_SUFFIX = "site-packages/sd_jwt/verifier.py";

/** The verifier.py pin from both published Python receipts' evidence; they must agree. */
export function receiptPin(resultsDir = join(KIT, "results")) {
  const pins = ["python-sd-jwt-v2.1", "python-sd-jwt-v2.3"].map((run) => {
    const ev = JSON.parse(readFileSync(join(resultsDir, run, "evidence.json"), "utf8"));
    const c = (ev.plan.components ?? []).find((x) => String(x.artifact_path).endsWith(PIN_PATH_SUFFIX));
    if (!c) throw new Error(`${run}: no ${PIN_PATH_SUFFIX} component in the plan`);
    return { sha256: c.artifact_sha256, byteLength: c.byte_length, path: c.artifact_path };
  });
  if (pins[0].sha256 !== pins[1].sha256 || pins[0].byteLength !== pins[1].byteLength) throw new Error("the two Python receipts pin different verifier.py files");
  return pins[0];
}

/** The receipt-pinned versions: requirements.lock (exact `name==version` lines, no hashes; historical evidence, never edited). */
export function pinnedVersions(lockPath = join(KIT, "configs", "python-sd-jwt", "py", "requirements.lock")) {
  const out = {};
  for (const l of readFileSync(lockPath, "utf8").split(/\r?\n/).map((x) => x.trim()).filter(Boolean)) {
    const m = /^([A-Za-z0-9_.-]+)==([^\s;]+)$/.exec(l);
    if (!m) throw new Error(`requirements.lock: not an exact pin: ${l}`);
    out[m[1]] = m[2];
  }
  return out;
}

/** The packages and versions a hashed lock names, and whether every entry carries at least one sha256 hash. */
export function hashedLockEntries(lockPath = join(KIT, "configs", "python-sd-jwt", "py", "requirements-hashed.lock")) {
  const text = readFileSync(lockPath, "utf8").split(/\r?\n/).filter((l) => !l.startsWith("#")).join("\n").replace(/\\\r?\n/g, " ");
  return text.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
    const m = /^([A-Za-z0-9_.-]+)==(\S+)\s*(.*)$/.exec(l);
    if (!m) throw new Error(`hashed lock: unexpected line: ${l.slice(0, 80)}`);
    return { name: m[1], version: m[2], hashes: [...m[3].matchAll(/--hash=sha256:([0-9a-f]{64})/g)].map((x) => x[1]) };
  });
}

/** Installed versions against the receipt-pinned ones; returns the differences (empty = all equal). Missing counts as different. */
export function compareVersions(installed, pins = pinnedVersions()) {
  const diffs = [];
  for (const [name, want] of Object.entries(pins)) if (installed[name] !== want) diffs.push(`${name}: installed ${installed[name] ?? "none"}, receipt-pinned ${want}`);
  return diffs;
}

/** verifier.py inside a venv: lib/python*\/site-packages (POSIX) or Lib/site-packages (Windows). */
export function findVerifierPy(venv) {
  const cands = [];
  const lib = join(venv, "lib");
  if (existsSync(lib)) for (const d of readdirSync(lib)) if (d.startsWith("python")) cands.push(join(lib, d, "site-packages", "sd_jwt", "verifier.py"));
  cands.push(join(venv, "Lib", "site-packages", "sd_jwt", "verifier.py"));
  return cands.find((p) => existsSync(p) && statSync(p).isFile()) ?? null;
}

/** Fail-closed comparison of the installed verifier.py with the receipt pin. */
export function checkPythonPin(venv, resultsDir) {
  const pin = receiptPin(resultsDir);
  const found = findVerifierPy(venv);
  if (found === null) return { ok: false, pin: pin.sha256, found: null, sha256: null, reason: `no ${PIN_PATH_SUFFIX} under ${venv}` };
  const b = readFileSync(found);
  const sha256 = createHash("sha256").update(b).digest("hex");
  if (sha256 !== pin.sha256 || (pin.byteLength !== undefined && b.length !== pin.byteLength))
    return { ok: false, pin: pin.sha256, found, sha256, reason: `installed verifier.py differs from the receipt pin (sha256 ${sha256}, ${b.length} bytes)` };
  return { ok: true, pin: pin.sha256, found, sha256, reason: null };
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const venv = resolve(process.argv[2] ?? join(KIT, "configs", "python-sd-jwt", "py", "venv"));
  const r = checkPythonPin(venv);
  console.log(`[python-pin] ${r.ok ? "MATCH" : "FAIL"}: pin ${r.pin}; found ${r.found ?? "none"}${r.reason ? "; " + r.reason : ""}`);
  process.exit(r.ok ? 0 : 1);
}
