// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Fails LOUDLY when a package's `test` script names a test file that does not exist (the runner would
// otherwise drop it silently). usage: node scripts/check-test-files.mjs <path/to/package.json>
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const pkgPath = resolve(process.argv[2] ?? "package.json");
const script = JSON.parse(readFileSync(pkgPath, "utf8")).scripts?.test ?? "";
const files = script.split(/\s+/).filter((t) => /\.(ts|mjs|js)$/.test(t) && !t.endsWith(".config.mjs"));
const missing = files.filter((f) => !existsSync(resolve(dirname(pkgPath), f)));
if (missing.length > 0) {
  console.error(`check-test-files: ${missing.length} test file(s) named in ${pkgPath} do not exist (refusing to run a silently smaller suite):\n  ${missing.join("\n  ")}`);
  process.exit(1);
}
console.log(`check-test-files: all ${files.length} named test files exist`);
