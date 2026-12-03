// SPDX-License-Identifier: Apache-2.0
// GREEN-11 Item 5 (Chair finding G10-D), standing test: the tracked packages/cli/dist/cli.js must be exactly the bundle the
// source builds. The test builds IN MEMORY (write: false) with the same options as `node esbuild.config.mjs`
// (CLI_BUILD_OPTIONS, through bundle-freshness.mjs) and fails when the tracked file's bytes differ. It never writes the tracked
// file, so a rebuild during a test run cannot make a stale artifact pass. Callers that run the tracked bundle without
// rebuilding: referee C7 K23-K27 / K24flags / K42boundary, tests/cli-smoke.test.ts, the agents-python ledger tests,
// evidence.yml tools-windows. The build was shown deterministic (two clean extractions, equal bytes):
// <local build folder>\green11\i5\determinism.txt.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..");
type Freshness = { fresh: boolean; trackedSha256: string; freshSha256: string; trackedLength: number; freshLength: number };
const load = async () => (await import(new URL("../bundle-freshness.mjs", import.meta.url).href)) as {
  freshBundleBytes: () => Promise<Uint8Array>; compareBundle: (a: Uint8Array, b: Uint8Array) => Freshness;
};

test("the tracked dist/cli.js is byte-identical to a fresh in-memory build of the current source", async () => {
  const tracked = join(CLI, "dist", "cli.js");
  assert.ok(existsSync(tracked), "dist/cli.js is absent");
  const { freshBundleBytes, compareBundle } = await load();
  const r = compareBundle(new Uint8Array(readFileSync(tracked)), await freshBundleBytes());
  assert.equal(r.fresh, true, `the tracked dist/cli.js (${r.trackedLength} bytes, ${r.trackedSha256}) is not the bundle the source builds (${r.freshLength} bytes, ${r.freshSha256}): rebuild with \`pnpm --filter blackbox build\` and commit it`);
});

test("negative control: a stale bundle (one byte changed, or empty) is reported as not fresh", async () => {
  const { freshBundleBytes, compareBundle } = await load();
  const fresh = await freshBundleBytes();
  const stale = Uint8Array.from(fresh); stale[stale.length - 2] = (stale[stale.length - 2] ?? 0) ^ 0x20;
  assert.equal(compareBundle(stale, fresh).fresh, false, "a bundle with one changed byte was reported fresh");
  assert.equal(compareBundle(new Uint8Array(), fresh).fresh, false, "an empty bundle was reported fresh");
  assert.equal(compareBundle(Uint8Array.from(fresh), fresh).fresh, true, "an identical copy was reported stale");
});
// Erratum (published copy, Owner decisions 1 Dec 2026). This file is a publication derivative, not a byte-identical copy of the original. In this published copy the names of evaluated SD-JWT libraries held for disclosure are replaced by "an SD-JWT library (held for disclosure)" or "a Rust SD-JWT library (held for disclosure)", and their identifying version and repository are removed, until disclosure to their maintainers. The original file is kept unchanged in the private repository; its SHA-256 is `898325c7ab7d01bc0d1b26b4e07fdeaf93bd331e97c4773cf78a8de068aec221`. No receipt or evidence file is altered.
