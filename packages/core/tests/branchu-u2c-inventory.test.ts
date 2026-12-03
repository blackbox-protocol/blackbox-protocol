// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// Branch U U2-c (design section 5 test 22; registered in 9e0856a). The authority-surface inventory is a checked artifact
// (items/design/BRANCH-U-AUTHORITY-INVENTORY.json). U-22b is RED BY DESIGN while any context key is OPEN_SURFACE: it is the release
// interlock (Chair). It must stay red and visible; it is never skipped, marked todo or weakened.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const inv = JSON.parse(readFileSync(join(here, "../../../items/design/BRANCH-U-AUTHORITY-INVENTORY.json"), "utf8")) as {
  components: Array<{ name: string; class: string; how?: string; why?: string }>; contextKeys: Array<{ key: string; class: string; how?: string; why?: string }>;
};
/** The ten keys as core declares them (identity-binding.ts CONTEXT_KEYS, read from the source: the constant is not exported). */
function coreContextKeys(): string[] {
  const src = readFileSync(join(here, "../src/identity-binding.ts"), "utf8");
  const m = /const CONTEXT_KEYS = [^[]*\[([^\]]*)\]/.exec(src);
  if (m === null) throw new Error("CONTEXT_KEYS not found in identity-binding.ts");
  return [...(m[1] as string).matchAll(/"([^"]+)"/g)].map((x) => x[1] as string);
}
const CLASSES = ["INSTALLED", "INERT_REQUEST_DATA", "OPEN_SURFACE"];

test("U-22a the inventory lists exactly core's verification-context keys (none missing, none extra), each with a known class", () => {
  const core = coreContextKeys();
  assert.equal(core.length, 10);
  assert.deepEqual(inv.contextKeys.map((k) => k.key).sort(), [...core].sort());
  for (const e of [...inv.components, ...inv.contextKeys]) assert.ok(CLASSES.includes(e.class), `${JSON.stringify(e)} class`);
});

test("U-22b RELEASE INTERLOCK (red by design until chain/replay lands): no inventory entry is OPEN_SURFACE", () => {
  const open = [...inv.components.map((c) => ({ name: c.name, class: c.class })), ...inv.contextKeys.map((k) => ({ name: k.key, class: k.class }))].filter((e) => e.class === "OPEN_SURFACE").map((e) => e.name);
  assert.deepEqual(open, [], `OPEN_SURFACE entries block release: ${open.join(", ")}`);
});

test("U-22c every INSTALLED entry names how it is installed; every INERT entry names why it cannot authorize", () => {
  for (const e of [...inv.components, ...inv.contextKeys]) {
    if (e.class === "INSTALLED") assert.ok((e.how ?? "").length > 10, `${JSON.stringify(e)} how`);
    if (e.class === "INERT_REQUEST_DATA") assert.ok((e.why ?? "").length > 10, `${JSON.stringify(e)} why`);
  }
});
