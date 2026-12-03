// SPDX-License-Identifier: Apache-2.0
// GREEN-10 Item 6: the Python planted-bug driver self-tests (evidence/green6/evidence) in the standard command. This file is in
// @blackbox/core's `test` script, so `pnpm -r test` (and .github/workflows/evidence.yml, which runs it) executes them. Each
// self-test is a child process; its exit code must be 0. The interpreter is $PYTHON, else `python` on Windows and `python3`
// elsewhere. (The tools/callgraph node tests are named directly in the same `test` script.)
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const drv = path.join(root, "evidence", "green6", "evidence");
const py = process.env["PYTHON"] ?? (process.platform === "win32" ? "python" : "python3");

for (const f of ["selftest_drivers.py", "selftest_main.py", "selftest_tap_accounting.py"]) {
  test(`python driver self-test ${f} exits 0`, () => {
    const r = spawnSync(py, ["-B", f], { cwd: drv, encoding: "utf8", timeout: 600_000 });
    assert.equal(r.error, undefined, `could not start ${py}: ${String(r.error)}`);
    assert.equal(r.status, 0, `${f} exit ${String(r.status)}\n${(r.stdout ?? "").slice(-2000)}\n${(r.stderr ?? "").slice(-1000)}`);
  });
}
