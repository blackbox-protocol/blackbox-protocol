// SPDX-License-Identifier: Apache-2.0
// Package metadata: the SDK and zod are pinned to exact versions (no range operators), the package is private,
// and no install script is declared.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

const pkg = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "package.json"), "utf8")) as {
  name: string; private: boolean; license: string; dependencies: Record<string, string>; devDependencies: Record<string, string>; scripts: Record<string, string>; bin: Record<string, string>;
};

test("package is private, Apache-2.0, with the expected bin", () => {
  assert.equal(pkg.name, "@blackbox/mcp-server");
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, "Apache-2.0");
  assert.equal(pkg.bin["blackbox-mcp-server"], "./bin/blackbox-mcp-server.mjs");
});

test("the MCP SDK and zod are pinned to exact versions", () => {
  assert.equal(pkg.dependencies["@modelcontextprotocol/sdk"], "1.32.2");
  assert.equal(pkg.dependencies["zod"], "4.6.6");
  for (const [k, v] of Object.entries({ ...pkg.dependencies, ...pkg.devDependencies })) {
    if (k === "@blackbox/core") assert.equal(v, "workspace:*");
    else assert.match(v, /^\d+\.\d+\.\d+$/, `${k} must be an exact version, got ${v}`);
  }
});

test("no install-time scripts", () => {
  for (const s of ["preinstall", "install", "postinstall", "prepare"]) assert.equal(pkg.scripts[s], undefined, s);
});
