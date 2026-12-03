// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// CLI package archive notices (Owner order of 30 Nov, item 4; registration items/launch/export18/SPLIT-REGISTRATION.md, before the change).
// dist/cli.js bundles @noble/ed25519 2.1.0 and @noble/hashes 1.5.0 (MIT): the packed archive must carry a NOTICE and their verbatim
// MIT licence texts. Checked on the actual `pnpm pack`-equivalent file list (package.json "files") and file contents.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const cli = join(dirname(fileURLToPath(import.meta.url)), "..");
const LICENSES = ["noble-ed25519-2.1.0.LICENSE", "noble-hashes-1.5.0.LICENSE"];

test("NOTICE-1 the cli package ships NOTICE and the bundled MIT licence texts (files field and files present)", () => {
  const files = (JSON.parse(readFileSync(join(cli, "package.json"), "utf8")) as { files: string[] }).files;
  assert.ok(files.includes("NOTICE"), JSON.stringify(files));
  assert.ok(files.includes("third-party-licenses"), JSON.stringify(files));
  // rc4 finding: with a NOTICE present, pnpm pack no longer added the workspace-root LICENSE; the package carries its own verbatim copy
  assert.ok(files.includes("LICENSE"), JSON.stringify(files));
  assert.deepEqual(readFileSync(join(cli, "LICENSE")), readFileSync(join(cli, "..", "..", "LICENSE")), "packages/cli/LICENSE is the root Apache-2.0 text verbatim");
  const notice = readFileSync(join(cli, "NOTICE"), "utf8");
  assert.match(notice, /@noble\/ed25519 2\.1\.0/);
  assert.match(notice, /@noble\/hashes 1\.5\.0/);
  for (const l of LICENSES) {
    const p = join(cli, "third-party-licenses", l);
    assert.ok(existsSync(p), l);
    assert.deepEqual(readFileSync(p), readFileSync(join(cli, "..", "..", "docs", "licensing", "third-party-licenses", l)), `${l} is a verbatim copy`);
    assert.match(readFileSync(p, "utf8"), /MIT License/i);
  }
});
