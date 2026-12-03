// SPDX-License-Identifier: Apache-2.0
// GREEN-11 Item 5: the CLI bundle freshness check, used by tests/green11-bundle-fresh.test.ts. freshBundleBytes() builds IN MEMORY
// with exactly the options of `node esbuild.config.mjs` (CLI_BUILD_OPTIONS) and never writes a file; compareBundle() compares two
// byte strings by SHA-256. Kept in one place so the test can also show that a stale bundle is reported (negative control).
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { CLI_BUILD_OPTIONS } from "./esbuild.config.mjs";

const sha = (b) => createHash("sha256").update(b).digest("hex");

/** The bytes the current source builds (in memory; nothing is written). */
export async function freshBundleBytes() {
  const out = await build({ ...CLI_BUILD_OPTIONS, write: false, logLevel: "silent" });
  const files = out.outputFiles ?? [];
  if (files.length !== 1) throw new Error(`expected exactly one output file, got ${files.length}`);
  return files[0].contents;
}

/** { fresh, trackedSha256, freshSha256, trackedLength, freshLength }: fresh only when the SHA-256 values are equal. */
export function compareBundle(trackedBytes, freshBytes) {
  const trackedSha256 = sha(trackedBytes);
  const freshSha256 = sha(freshBytes);
  return { fresh: trackedSha256 === freshSha256, trackedSha256, freshSha256, trackedLength: trackedBytes.length, freshLength: freshBytes.length };
}
