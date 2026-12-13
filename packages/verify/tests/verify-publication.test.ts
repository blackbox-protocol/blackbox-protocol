// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Chair ruling GAP-AUDIT G7 (2 Dec 2026): the publication-signature command. Each test builds its own
// small export and a manifest signed by a throwaway Ed25519 key made here (never a real key), then checks: a valid signature passes;
// an altered manifest, a wrong fingerprint, a missing fingerprint, a substituted export file and a substituted receipt each fail.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { publicationManifestTbs } from "../src/publication-manifest.ts";
import { exportManifestText, runVerifyPublication } from "../src/verify-publication.ts";

const sha = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
const canon = (v: unknown): string => Array.isArray(v) ? `[${v.map(canon).join(",")}]` : v !== null && typeof v === "object" ? `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`).join(",")}}` : JSON.stringify(v);

interface Fixture { exp: string; out: string; manifest: string; sig: string; pub: string; fingerprint: string; receipt: Uint8Array }
function fixture(namedFingerprint?: "own" | "other"): Fixture {
  const root = mkdtempSync(join(tmpdir(), "vp-"));
  const exp = join(root, "export"); const out = join(root, "pub");
  mkdirSync(join(exp, "results/run-a"), { recursive: true }); mkdirSync(out);
  writeFileSync(join(exp, "README.md"), "# release\n");
  const receipt = new Uint8Array([0xd2, 0x84, 1, 2, 3, 4]);
  writeFileSync(join(exp, "results/run-a/receipt.cbor"), receipt);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = new Uint8Array(publicKey.export({ format: "der", type: "spki" })).slice(-32);
  const named = namedFingerprint === undefined ? {} : { publicationKey: { algorithm: "Ed25519", fingerprintSha256: namedFingerprint === "own" ? sha(raw) : "0".repeat(64) } };
  const manifest = Buffer.from(canon({ format: "bb-publication-manifest-1", release: { exportManifestSha256: sha(exportManifestText(exp)) }, ...named, results: [{ run: "run-a", receiptSha256: sha(receipt) }] }), "utf8");
  writeFileSync(join(out, "publication-manifest.json"), manifest);
  writeFileSync(join(out, "publication-manifest.sig"), sign(null, Buffer.from(publicationManifestTbs(new Uint8Array(manifest))), privateKey));
  writeFileSync(join(out, "publication-key.pub.hex"), Buffer.from(raw).toString("hex") + "\n");
  return { exp, out, manifest: join(out, "publication-manifest.json"), sig: join(out, "publication-manifest.sig"), pub: join(out, "publication-key.pub.hex"), fingerprint: sha(raw), receipt };
}
const run = (f: Fixture, extra: string[] = ["--fingerprint", f.fingerprint, "--export", f.exp]) => runVerifyPublication([f.manifest, f.sig, f.pub, ...extra]);

test("VP-1 a valid signature, the right fingerprint and an unchanged export pass (exit 0)", () => {
  const f = fixture(); const r = run(f);
  assert.equal(r.code, 0, r.lines.join("\n"));
  assert.match(r.lines.at(-1)!, /^VALID/);
});

test("VP-2 an altered manifest fails the signature check (exit 1)", () => {
  const f = fixture();
  const m = Buffer.from(readFileSync(f.manifest)); m.writeUInt8(m.readUInt8(m.length - 2) ^ 1, m.length - 2); writeFileSync(f.manifest, m);
  const r = run(f, ["--fingerprint", f.fingerprint]);
  assert.equal(r.code, 1); assert.match(r.lines[0]!, /^FAIL \| signature and fingerprint \| signature does not verify/);
});

test("VP-3 a wrong fingerprint fails even though the signature is good (exit 1)", () => {
  const f = fixture(); const wrong = f.fingerprint.replace(/^./, (c) => (c === "0" ? "1" : "0"));
  const r = run(f, ["--fingerprint", wrong, "--export", f.exp]);
  assert.equal(r.code, 1); assert.match(r.lines[0]!, /does not match the published fingerprint/);
});

test("VP-4 no fingerprint: the command refuses (exit 2) and checks nothing", () => {
  const f = fixture();
  for (const extra of [[], ["--export", f.exp], ["--fingerprint", "abc"]]) {
    const r = run(f, extra);
    assert.equal(r.code, 2); assert.match(r.lines[0]!, /--fingerprint/);
  }
});

test("VP-5 a substituted export file fails the export-manifest check (exit 1)", () => {
  const f = fixture(); writeFileSync(join(f.exp, "README.md"), "# release, edited\n");
  const r = run(f);
  assert.equal(r.code, 1); assert.ok(r.lines.some((l) => /^FAIL \| export manifest/.test(l)), r.lines.join("\n"));
});

test("VP-7 (v1.0.1) a manifest that names its key fingerprint: the right one passes, another one fails; a v1.0.0 manifest without it is reported, not failed", () => {
  const ok = run(fixture("own"));
  assert.equal(ok.code, 0, ok.lines.join("\n")); assert.ok(ok.lines.some((l) => /^PASS \| manifest key fingerprint/.test(l)));
  const bad = run(fixture("other"));
  assert.equal(bad.code, 1); assert.ok(bad.lines.some((l) => /^FAIL \| manifest key fingerprint/.test(l)), bad.lines.join("\n"));
  const old = run(fixture());
  assert.equal(old.code, 0); assert.ok(old.lines.some((l) => /^INFO \| manifest key fingerprint/.test(l)));
});

test("VP-6 a substituted receipt fails the receipt check (the listed receipt is no longer in the export) (exit 1)", () => {
  const f = fixture(); writeFileSync(join(f.exp, "results/run-a/receipt.cbor"), new Uint8Array([0xd2, 0x84, 9, 9]));
  const r = run(f);
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => /^FAIL \| result receipts \| 0 of 1 .*missing: run-a/.test(l)), r.lines.join("\n"));
});
