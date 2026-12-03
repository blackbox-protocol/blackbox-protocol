// SPDX-License-Identifier: Apache-2.0
//
// Post-build declaration fixup.
//
// TypeScript's `rewriteRelativeImportExtensions` rewrites relative `.ts` module
// specifiers to `.js` in emitted JavaScript, but leaves `.ts` specifiers in the
// re-exports/imports of emitted `.d.ts` declaration files. An external consumer
// receives only `dist/*.js` + `dist/*.d.ts` (no `.ts` source), so declaration
// specifiers must reference the sibling `.js` form to resolve under NodeNext.
//
// This pass rewrites relative `from "./x.ts"` / `import("./x.ts")` specifiers in
// every emitted `.d.ts` to `.js`. It is deterministic (sorted traversal, no
// timestamps, no environment-specific content) so identical declaration inputs
// yield byte-identical outputs.

import { readdirSync, readFileSync, writeFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const distDir = fileURLToPath(new URL("../dist", import.meta.url));

function collectDeclarations(dir) {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...collectDeclarations(full));
    else if (name.endsWith(".d.ts")) out.push(full);
  }
  return out;
}

// Relative specifiers only (start with "." ), ending in ".ts", in `from "..."`
// and `import("...")` positions. TypeScript-generated declarations only use the
// double-quoted form.
const FROM_RE = /(\bfrom\s*")(\.[^"]*?)\.ts(")/g;
const IMPORT_RE = /(\bimport\(\s*")(\.[^"]*?)\.ts("\s*\))/g;

let changed = 0;
for (const file of collectDeclarations(distDir)) {
  const src = readFileSync(file, "utf8");
  const next = src.replace(FROM_RE, "$1$2.js$3").replace(IMPORT_RE, "$1$2.js$3");
  if (next !== src) {
    writeFileSync(file, next);
    changed++;
  }
}

console.log(`rewrote .ts -> .js specifiers in ${changed} declaration file(s)`);
