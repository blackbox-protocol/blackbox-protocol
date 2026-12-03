// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. B5 controls PV-1..PV-6 (items/launch/B5-REGISTRATION.md): public verification of a referee TEST receipt,
// tamper rejection, publication-manifest verification and the package's import isolation. Uses the public reproduction results copy
// (packages/repro/results) when present, else the private results tree (staging), so the same test runs in both trees.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519PublicKey, ed25519Sign, sha256 } from "@blackbox/core";
import { recheckRun } from "../src/recheck.ts";
import { publicationManifestTbs, verifyPublicationManifest } from "../src/publication-manifest.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "../../..");
const RUN = [join(REPO, "packages/repro/results/sd-jwt-js-v2.1"), join(REPO, "items/launch/results/lf2/sd-jwt-js-v2.1")].find((p) => existsSync(join(p, "receipt.cbor"))) as string;
const copy = (): string => { const d = join(mkdtempSync(join(tmpdir(), "pv-")), "run"); cpSync(RUN, d, { recursive: true }); return d; };

test("PV-1 the LF2 sd-jwt-js v2.1 TEST receipt rechecks PASS with public code (signature, bindings, derived judgment, components, corpus)", () => {
  assert.ok(RUN !== undefined, "no run folder found");
  const r = recheckRun(RUN);
  console.log(`PV-1 | ${r.status} | ${r.detail}`);
  assert.equal(r.status, "PASS", r.detail);
});

test("PV-2 one flipped signature byte FAILS", () => {
  const d = copy(); const b = readFileSync(join(d, "receipt.cbor")); b[b.length - 1] = (b[b.length - 1] as number) ^ 0x01; writeFileSync(join(d, "receipt.cbor"), b);
  assert.equal(recheckRun(d).status, "FAIL");
});

test("PV-3 one edited observation in evidence.json FAILS (receipt unchanged)", () => {
  const d = copy(); const e = JSON.parse(readFileSync(join(d, "evidence.json"), "utf8")) as { recorderOutput: { observations: { observed: string }[] } };
  const o = e.recorderOutput.observations[0] as { observed: string }; o.observed = o.observed === "ACCEPT" ? "REJECT" : "ACCEPT";
  writeFileSync(join(d, "evidence.json"), JSON.stringify(e));
  assert.equal(recheckRun(d).status, "FAIL");
});

test("PV-4 one byte changed in a frozen corpus input FAILS (corpus roots)", () => {
  const corpora = join(mkdtempSync(join(tmpdir(), "pv-corpus-")), "corpus");
  cpSync(join(REPO, "packages/referee/corpus"), corpora, { recursive: true });
  const inputs = join(corpora, "sdjwt-v2.1", "inputs");
  const f = join(inputs, readdirSync(inputs)[0] as string); const b = readFileSync(f); b[0] = (b[0] as number) ^ 0x01; writeFileSync(f, b);
  const r = recheckRun(RUN, { corpora });
  assert.equal(r.status, "FAIL", r.detail);
});

test("PV-5 publication manifest: a throwaway-key signature verifies; an edited byte or another key FAILS", () => {
  const sk = sha256(new TextEncoder().encode("pv-5-throwaway-TEST-key")); const pk = ed25519PublicKey(sk);
  const manifest = new TextEncoder().encode('{"format":"bb-publication-manifest-1","release":{"exportCommit":"test"}}');
  const sig = ed25519Sign(publicationManifestTbs(manifest), sk);
  const ok = verifyPublicationManifest(manifest, sig, pk);
  assert.equal(ok.ok, true, ok.reason ?? "");
  assert.equal(verifyPublicationManifest(manifest, sig, pk, ok.keyFingerprint as string).ok, true);
  const edited = Uint8Array.from(manifest); edited[5] = (edited[5] as number) ^ 1;
  assert.equal(verifyPublicationManifest(edited, sig, pk).ok, false);
  assert.equal(verifyPublicationManifest(manifest, sig, ed25519PublicKey(sha256(new TextEncoder().encode("other")))).ok, false);
  assert.equal(verifyPublicationManifest(manifest, ed25519Sign(manifest, sk), pk).ok, false, "a signature over the bare manifest (no domain) is refused");
});

test("PV-6 packages/verify/src imports nothing from referee, gate, mcp-server, tools or evidence", () => {
  const src = join(HERE, "..", "src");
  const bad: string[] = [];
  for (const f of readdirSync(src)) {
    const t = readFileSync(join(src, f), "utf8");
    for (const m of t.matchAll(/from "([^"]+)"/g)) if (/referee\/src|\/gate\/|mcp-server|\/tools\/|evidence\//.test(m[1] as string) || /@blackbox\/(referee|gate|mcp-server|lab|evidence|pqsig)/.test(m[1] as string)) bad.push(`${f}: ${m[1]}`);
  }
  assert.deepEqual(bad, []);
});
