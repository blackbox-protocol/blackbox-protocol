// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// S8-28 package-surface rows (28 Nov 2026). Found: "@blackbox/core/ml-dsa" exported issueMlDsaAttestationWith(build, legacyInput),
// an ISSUANCE function that accepted a caller's header builder and so signed without a stream ID (fixed in 1900071; the issuer is
// now src/ml-dsa-issuer.ts, which no package path exposes). Raw primitives (ed25519Sign, buildSigStructure, buildCoseSign1) can
// still hand-build a stream-less receipt; by S8-28's design such a receipt is legacy and never a replay pass. These rows hold
// the issuance API to its rule. After Blackbox 45's review, a POSITIVE list replaces the earlier name pattern:
//   (1) every subpath in package.json "exports" is in api/core-api.json, and its runtime exports are EXACTLY the names declared
//       there: a new export turns this row red until it is declared and classified;
//   (2) every exported function that issues or cosigns a receipt refuses a missing stream ID before anything is signed, and the
//       list of such functions is itself pinned (a new issue*/cosign* export must be added here).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as core from "../src/index.ts";
import { issueMlDsaAttestation, ML_DSA_44_ALG } from "../src/ml-dsa.ts";
import { issueMultiSignerAttestation as issueLegacyMultiSigner } from "../src/legacy-issuance.ts";
import { es256GenerateKeyPair } from "../src/es256-node.ts";

const CORE = join(dirname(fileURLToPath(import.meta.url)), "..");
const exportsMap = (JSON.parse(readFileSync(join(CORE, "package.json"), "utf8")) as { exports: Record<string, string> }).exports;
const manifest = JSON.parse(readFileSync(join(CORE, "api", "core-api.json"), "utf8")) as {
  exports: Record<string, ReadonlyArray<{ name: string; kind: string; stability: string }>>;
};

test("S828-SURFACE every exported subpath's runtime exports are exactly the names api/core-api.json declares", async () => {
  const subpaths = Object.entries(exportsMap);
  assert.ok(subpaths.length >= 5, "the exports map was read");
  const problems: string[] = [];
  for (const [sub, file] of subpaths) {
    const declared = manifest.exports[sub];
    if (declared === undefined) { problems.push(`${sub}: not in api/core-api.json`); continue; }
    const want = declared.filter((e) => e.kind === "runtime").map((e) => e.name).sort();
    const mod = (await import(pathToFileURL(join(CORE, file)).href)) as Record<string, unknown>;
    const got = Object.keys(mod).sort();
    for (const n of got) if (!want.includes(n)) problems.push(`${sub}: ${n} is exported but not declared`);
    for (const n of want) if (!got.includes(n)) problems.push(`${sub}: ${n} is declared but not exported`);
  }
  assert.deepEqual(problems, [], problems.join("; "));
});

const ISSUERS = ["cosignAttestation", "cosignAttestationWithSecretKeyCleanup", "cosignMixedAttestation", "issueAttestation",
  "issueAttestationWithSecretKeyCleanup", "issueEs256Attestation", "issueMixedMultiSignerAttestation", "issueMultiSignerAttestation",
  "issueMultiSignerAttestationWithSecretKeyCleanup", "./ml-dsa:issueMlDsaAttestation"].sort();

test("S828-SURFACE the list of exported issue*/cosign* functions is pinned (a new one must get a refusal row below)", () => {
  const found: string[] = [];
  for (const [sub, list] of Object.entries(manifest.exports)) {
    for (const e of list) if (e.kind === "runtime" && /^(issue|cosign)/.test(e.name)) found.push(sub === "." ? e.name : `${sub}:${e.name}`);
  }
  assert.deepEqual(found.sort(), ISSUERS);
});

const sk = (seed: number): Uint8Array => new Uint8Array(32).map((_, i) => (seed * 13 + i + 5) & 0xff);
const BASE = { issuerId: "s828-surface", keyVersion: 0, nonce: new Uint8Array(16).fill(9), counter: 1n,
  timestamp: "2026-11-28T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([1, 2]) };
const ed = (seed: number) => ({ secretKey: sk(seed), publicKey: core.ed25519PublicKey(sk(seed)) });
const refusedForStream = (f: () => unknown): void =>
  assert.throws(f, (e: unknown) => e instanceof core.IssuanceError && /stream ?ID|streamId/i.test((e as Error).message) && /nothing was signed/.test((e as Error).message));

test("S828-SURFACE every exported issuer refuses a missing stream ID before signing", () => {
  const k = ed(1);
  const co = { issuerId: "s828-co", keyVersion: 0, ...ed(2) };
  refusedForStream(() => core.issueAttestation({ ...BASE, ...k } as never));
  refusedForStream(() => core.issueAttestationWithSecretKeyCleanup({ ...BASE, ...ed(3) } as never));
  refusedForStream(() => core.issueMultiSignerAttestation({ ...BASE, ...k, cosigners: [co] } as never));
  refusedForStream(() => core.issueMultiSignerAttestationWithSecretKeyCleanup({ ...BASE, ...ed(4), cosigners: [] } as never));
  // sign-callback issuers: refused before sign() is ever called
  let calls = 0;
  const p = es256GenerateKeyPair();
  const counting = (m: Uint8Array): Uint8Array => { calls++; return p.sign(m); };
  refusedForStream(() => core.issueEs256Attestation({ ...BASE, publicKey: p.publicKey, sign: counting } as never));
  refusedForStream(() => core.issueMixedMultiSignerAttestation({ ...BASE, signer: { kind: "p256", issuerId: "s828-p", keyVersion: 0, publicKey: p.publicKey, sign: counting } } as never));
  refusedForStream(() => issueMlDsaAttestation({ ...BASE, alg: ML_DSA_44_ALG, publicKey: new Uint8Array(1312),
    sign: () => { calls++; return new Uint8Array(2420); }, verify: () => true } as never));
  assert.equal(calls, 0, "sign() was called");
  // cosigners: a body with no stream ID cannot be cosigned (cosign keeps the body's stream ID and cannot add one)
  const body = issueLegacyMultiSigner({ ...BASE, ...k, cosigners: [] });
  refusedForStream(() => core.cosignAttestation(body, co));
  refusedForStream(() => core.cosignAttestationWithSecretKeyCleanup(body, { ...co, ...ed(5) }));
  refusedForStream(() => core.cosignMixedAttestation(body, { kind: "p256", issuerId: "s828-p", keyVersion: 0, publicKey: p.publicKey, sign: counting }));
  assert.equal(calls, 0, "sign() was called by a cosign");
});

test("S828-SURFACE control: each issuer still signs when the stream ID is given", () => {
  const k = ed(6);
  assert.ok(core.issueAttestation({ ...BASE, ...k, streamId: "s828-surface" }).length > 0);
  const body = core.issueMultiSignerAttestation({ ...BASE, ...k, streamId: "s828-surface", cosigners: [] });
  assert.ok(core.cosignAttestation(body, { issuerId: "s828-co2", keyVersion: 0, ...ed(7) }).length > body.length);
  const p = es256GenerateKeyPair();
  assert.ok(core.issueEs256Attestation({ ...BASE, publicKey: p.publicKey, sign: p.sign, streamId: "s828-surface" }).length > 0);
});
