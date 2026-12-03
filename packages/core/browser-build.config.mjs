// SPDX-License-Identifier: Apache-2.0
// Browser/edge ESM bundler config for @blackbox/core.
//
// Output: dist/browser/blackbox-core.js — a single self-contained ESM bundle
// targeting browsers and standards-conformant edge runtimes. The bundle is
// plain JavaScript ESM; this is NOT a WASM module. No .wasm artifact is
// produced or required by this build.
//
// The build fails if any unresolved Node built-in surfaces during bundling.

import { build } from "esbuild";
import { writeFileSync } from "node:fs";

const result = await build({
  entryPoints: ["src/index.ts"],
  bundle: true,
  platform: "browser",
  target: ["es2022"],
  format: "esm",
  outfile: "dist/browser/blackbox-core.js",
  // Bundle every npm package; no externals — the output must be standalone.
  packages: "bundle",
  external: [],
  metafile: true,
  logLevel: "warning",
  logLimit: 0,
  // Replace process.env.NODE_ENV at build time so any conditional dead-code
  // in dependencies tree-shakes away cleanly under browser/edge bundling.
  define: {
    "process.env.NODE_ENV": JSON.stringify("production"),
  },
});

// Fail loudly if any warning indicates unresolved Node built-ins, missing
// modules, or platform-incompatible references that would surface only at
// runtime in a browser/edge context.
const blockers = (result.warnings ?? []).filter((w) => {
  const text = (w.text ?? "").toLowerCase();
  return (
    text.includes("node:") ||
    text.includes("node built-in") ||
    text.includes("could not resolve") ||
    text.includes("unresolved")
  );
});
if (blockers.length > 0) {
  for (const w of blockers) {
    const loc = w.location
      ? ` (${w.location.file}:${w.location.line}:${w.location.column})`
      : "";
    console.error(`BUILD WARNING (blocker)${loc}: ${w.text}`);
  }
  process.exit(1);
}

writeFileSync(
  "dist/browser/blackbox-core.meta.json",
  JSON.stringify(result.metafile ?? {}, null, 2),
);

console.log("built dist/browser/blackbox-core.js");
