// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Installs the three pinned reference adapters from their lockfiles only:
//   - configs/sd-jwt-js/js and configs/auth0-mdl/js: `npm ci --ignore-scripts` (package-lock.json integrity);
//   - configs/python-sd-jwt/py/venv: a venv, then `pip install --require-hashes --no-deps -r requirements-hashed.lock` (the versions the
//     receipts pin, every PyPI file hash), then two fail-closed checks: every installed version EQUALS requirements.lock (the
//     receipt-pinned, hash-less original, untouched), and the receipt-pinned sd_jwt/verifier.py matches by sha256 (python-pin.mjs).
// Prints each step; exits nonzero on the first failure (nothing is skipped silently). usage: node scripts/install-adapters.mjs [--python <exe>]
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkPythonPin, compareVersions, pinnedVersions } from "./python-pin.mjs";

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const basePython = args.includes("--python") ? args[args.indexOf("--python") + 1] : "python";
const run = (label, exe, a, cwd) => {
  console.log(`[install] ${label}: ${exe} ${a.join(" ")}`);
  const r = spawnSync(exe, a, { cwd, stdio: "inherit", shell: process.platform === "win32" && exe === "npm" });
  if (r.status !== 0) { console.error(`[install] FAILED: ${label} (exit ${String(r.status)})`); process.exit(1); }
};
for (const c of ["sd-jwt-js", "auth0-mdl"]) run(`${c} (npm ci)`, "npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund"], join(KIT, "configs", c, "js"));
const venv = join(KIT, "configs", "python-sd-jwt", "py", "venv");
if (!existsSync(venv)) run("python venv", basePython, ["-m", "venv", venv], KIT);
const vpy = existsSync(join(venv, "Scripts", "python.exe")) ? join(venv, "Scripts", "python.exe") : join(venv, "bin", "python");
// B12 fix, Amendment A1 (45; items/launch/ci14/B12-FIX-REGISTRATION.md): the receipt-pinned requirements.lock (exact pins, no hashes) is
// historical evidence and stays untouched. The kit installs from requirements-hashed.lock (the SAME versions, every PyPI file hash) with
// --require-hashes, then asserts every installed version EQUALS the receipt-pinned one, then checks the receipt-pinned verifier.py by sha256.
run("python-sd-jwt (pip --require-hashes, requirements-hashed.lock)", vpy,
  ["-m", "pip", "install", "--disable-pip-version-check", "--require-hashes", "--no-deps", "-r", join(KIT, "configs", "python-sd-jwt", "py", "requirements-hashed.lock")], KIT);
const pins = pinnedVersions();
const q = spawnSync(vpy, ["-I", "-c", `import json, importlib.metadata as m\nout = {}\nfor n in ${JSON.stringify(Object.keys(pins))}:\n    try: out[n] = m.version(n)\n    except Exception: out[n] = None\nprint(json.dumps(out))`], { encoding: "utf8" });
const diffs = q.status === 0 ? compareVersions(JSON.parse(q.stdout.trim()), pins) : [`version query failed: ${q.stderr}`];
console.log(`[install] installed versions vs receipt-pinned requirements.lock: ${diffs.length === 0 ? `EQUAL (${Object.keys(pins).length} packages)` : "DIFFER: " + diffs.join("; ")}`);
if (diffs.length > 0) { console.error("[install] FAILED: an installed Python package version differs from the receipt-pinned version"); process.exit(1); }
const pin = checkPythonPin(venv);
console.log(`[install] receipt-pinned verifier.py: ${pin.ok ? "MATCH" : "FAIL"} (pin ${pin.pin}; found ${pin.found ?? "none"}${pin.reason ? "; " + pin.reason : ""})`);
if (!pin.ok) { console.error("[install] FAILED: the installed python-sd-jwt does not match the published receipts' pin"); process.exit(1); }
console.log("[install] done: three reference adapters installed from their pinned lockfiles; the receipt-pinned Python file matches");
