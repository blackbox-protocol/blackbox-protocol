// SPDX-License-Identifier: Apache-2.0
// esbuild bundler config for the blackbox CLI.
//
// Output: dist/cli.js — single self-contained ESM bundle for Node 20+, with a
// "#!/usr/bin/env node" shebang banner so it can run as a bin entry. All
// transitive deps (@blackbox/core source, @noble/ed25519, @noble/hashes) are
// inlined so the published CLI has zero runtime dependencies.
//
// GREEN-11 Item 5: the options are exported (CLI_BUILD_OPTIONS) so the standing freshness test
// (tests/green11-bundle-fresh.test.ts) builds with exactly these options in memory and compares the result with the tracked
// dist/cli.js. absWorkingDir pins the directory paths are resolved from; the bundle bytes are the same as before.
// `node esbuild.config.mjs` still writes dist/cli.js; importing this module builds nothing.

import { build } from "esbuild";
import { dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));

export const CLI_BUILD_OPTIONS = Object.freeze({
  absWorkingDir: HERE,
  entryPoints: ["src/cli.ts"],
  bundle: true,
  platform: "node",
  target: "node20",
  format: "esm",
  outfile: "dist/cli.js",
  banner: { js: "#!/usr/bin/env node\n// SPDX-License-Identifier: Apache-2.0" },
  // Bundle every npm package; only node:* builtins remain external.
  packages: "bundle",
  // Suppress the indirect-require warning that esbuild may emit for bundled
  // dependencies that use dynamic require/new Function fallback paths.
  // Defensive: we don't want such warnings to fail the build.
  logOverride: {
    "indirect-require": "silent",
  },
});

if (process.argv[1] !== undefined && pathToFileURL(process.argv[1]).href === import.meta.url) {
  await build({ ...CLI_BUILD_OPTIONS });
  console.log("built dist/cli.js");
}
