// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// Public/private test split (Owner order of 30 Nov, item 4; registration items/launch/export18/SPLIT-REGISTRATION.md, written before the
// change). Core's own `test` script must be runnable from the PUBLIC tree alone, and a test file it names must never be dropped silently.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const core = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const listed = (pkg: string): string[] => (JSON.parse(readFileSync(pkg, "utf8")) as { scripts: Record<string, string> }).scripts["test"]!.split(/\s+/).filter((t) => /\.(ts|mjs|js)$/.test(t) && !t.endsWith(".config.mjs"));

test("SPLIT-1 every test file core's test script names exists and lies inside packages/core", () => {
  const files = listed(join(core, "package.json"));
  assert.ok(files.length > 50, `${files.length} files`);
  const outside = files.filter((f) => !resolve(core, f).startsWith(core));
  const missing = files.filter((f) => !existsSync(resolve(core, f)));
  assert.deepEqual(outside, [], "test files outside the public package");
  assert.deepEqual(missing, [], "named test files that do not exist");
});

test("SPLIT-1b no listed core test reaches into a non-public tree (tools/, evidence/, other packages' sources)", () => {
  const bad: string[] = [];
  for (const f of listed(join(core, "package.json"))) {
    const text = readFileSync(resolve(core, f), "utf8");
    if (/\.\.\/\.\.\/\.\.\/(tools|evidence)\//.test(text) || /["'](tools|evidence)["']\s*,/.test(text) || /packages[\\/"', ]+(connectors|gate|mcp-server|referee|lab|evidence|tlog|pqsig)\b/.test(text)) bad.push(f);
  }
  assert.deepEqual(bad, []);
});

test("SPLIT-2 a named test file that is missing fails LOUDLY (scripts/check-test-files.mjs exits nonzero and names it)", () => {
  const checker = join(core, "scripts", "check-test-files.mjs");
  assert.ok(existsSync(checker), "scripts/check-test-files.mjs");
  const dir = mkdtempSync(join(tmpdir(), "split2-"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ scripts: { test: "tsx --test tests/present.test.ts tests/absent.test.ts" } }));
  writeFileSync(join(dir, "present.test.ts"), "");
  const r = spawnSync(process.execPath, [checker, join(dir, "package.json")], { encoding: "utf8" });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /absent\.test\.ts/);
  const ok = spawnSync(process.execPath, [checker, join(core, "package.json")], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
});
