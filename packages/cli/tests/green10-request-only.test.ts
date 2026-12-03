// SPDX-License-Identifier: Apache-2.0
// GREEN-10 Item 5 path L1: `blackbox verify` (the real CLI command), run as a child process through BOTH the built bundle
// (dist/cli.js; in the Item-8 fresh checkout it is rebuilt from CODE HEAD first, Item 5c) and the TypeScript source (src/cli.ts via
// tsx). For each: (i) a key revoked by the supplied bundle is rejected end to end; (ii) missing revocation evidence fails closed;
// (iii) an identity mismatch (another --signer-key-id) is rejected; (iv) a replayed receipt is rejected under --replay-state (strict);
// (v) the result is request-only: its JSON output carries the seven-axis verdict and nothing that says or implies registry-backed
// authority (the CLI takes no registry and offers no way to state a required authority level: AWAITING-U2). Positive control kept.
// Written before any Item-5 change and run on the unmodified sources first (logs\i5-baseline.txt). Synthetic keys only.
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";
import { ed25519PublicKey, issueAttestation, serializeKeyId } from "@blackbox/core";

const PKG = join(dirname(fileURLToPath(import.meta.url)), "..");
const RUNNERS: Array<[string, string[]]> = [["dist/cli.js", [join(PKG, "dist", "cli.js")]], ["src/cli.ts", ["--import", "tsx", join(PKG, "src", "cli.ts")]]];
const sk = new Uint8Array(32).map((_, i) => (i * 3 + 17) & 0xff);
const pk = ed25519PublicKey(sk);
const KID = { issuerId: "g10-cli", keyVersion: 0 };
const dir = mkdtempSync(join(tmpdir(), "g10-cli-"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const put = (name: string, data: string | Uint8Array): string => { const p = join(dir, name); writeFileSync(p, data); return p; };
const receipt = put("r.cbor", issueAttestation({ issuerId: "g10-cli", keyVersion: 0, secretKey: sk, publicKey: pk, nonce: new Uint8Array(16).fill(5),
  counter: 1n, timestamp: "2026-06-01T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1]), streamId: "g10-cli-stream" }));
const bundle = (o: { revoked?: string[] | null } = {}): string => put(`b-${Math.random().toString(16).slice(2)}.json`, JSON.stringify({
  bundleVersion: 0, authorizedIssuers: [KID], publicKeysByKeyId: { [serializeKeyId(KID)]: hex(pk) },
  ...(o.revoked === null ? {} : { revokedKeyIds: o.revoked ?? [] }),
}));
const run = (r: string[], args: string[]) => {
  const p = spawnSync(process.execPath, [...r, ...args], { cwd: PKG, encoding: "utf8", timeout: 60_000 });
  let json: Record<string, unknown> | null = null;
  try { json = JSON.parse(p.stdout) as Record<string, unknown>; } catch { json = null; }
  return { code: p.status, stdout: p.stdout, json };
};
const verify = (r: string[], extra: string[] = [], b = bundle(), signer = "g10-cli:0") => run(r, ["verify", receipt, "--bundle", b, "--signer-key-id", signer, "--json", ...extra]);

for (const [name, r] of RUNNERS) {
  test(`L1 ${name}: positive control: a valid receipt against its bundle exits 0, composite true`, () => {
    const v = verify(r);
    assert.equal(v.code, 0, v.stdout);
    assert.equal(v.json?.["composite"], true);
  });
  test(`L1 ${name} (i): a key revoked by the supplied bundle is rejected (exit 1, revocation false)`, () => {
    const v = verify(r, [], bundle({ revoked: ["g10-cli:0"] }));
    assert.equal(v.code, 1, v.stdout);
    assert.equal((v.json?.["axes"] as Record<string, unknown>)["revocation"], false);
  });
  test(`L1 ${name} (ii): missing revocation evidence (no revokedKeyIds) fails closed`, () => {
    const v = verify(r, [], bundle({ revoked: null }));
    assert.notEqual(v.code, 0, v.stdout);
  });
  test(`L1 ${name} (iii): an identity mismatch (another --signer-key-id) is rejected`, () => {
    const v = verify(r, [], bundle(), "someone-else:0");
    assert.notEqual(v.code, 0, v.stdout);
  });
  test(`L1 ${name} (iv): a replayed receipt is rejected under --replay-state (strict)`, () => {
    const state = join(dir, `replay-${name.replace(/\W/g, "")}.json`);
    const first = verify(r, ["--replay-state", state]);
    assert.equal(first.code, 0, first.stdout);
    const second = verify(r, ["--replay-state", state]);
    assert.equal(second.code, 1, second.stdout);
    assert.equal((second.json?.["axes"] as Record<string, unknown>)["replay"], false);
  });
  test(`L1 ${name} (v): the result is request-only: only the verdict fields, no registry-backed claim`, () => {
    const v = verify(r);
    assert.deepEqual(Object.keys(v.json ?? {}).sort(), ["axes", "composite", "perAxisErrors"]);
    assert.doesNotMatch(v.stdout, /registry/i);
  });
}
