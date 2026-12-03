// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// ORDER GROUP 1, S8-28 step 4, Part B (Owner ruling "a"): the CALLER supplies the stream ID; there is no default, it is never
// generated per call, and a missing one is a hard failure. `blackbox sign` without --stream-id fails with a clear error and writes
// no receipt; with one, the receipt carries it. `blackbox cosign` adds a signature to an existing envelope, whose protected headers
// it cannot change: on an input that carries no stream ID it fails the same way and writes nothing; otherwise the cosigned receipt
// carries the input's stream ID. Runs the built dist/cli.js as a child process, like cli-smoke.test.ts. Synthetic keys only.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { test } from "node:test";

import { ed25519PublicKey, parseCoseSign, parseCoseSign1, parseProtectedHeaders } from "@blackbox/core";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueMultiSignerAttestation } from "../../core/src/legacy-issuance.ts";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
const run = (args: string[]): { code: number; err: string } => {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000 });
  return { code: r.status ?? -1, err: `${r.stderr ?? ""}${r.stdout ?? ""}` };
};
const dir = mkdtempSync(join(tmpdir(), "c7-s828-cli-"));
const sk = new Uint8Array(32).map((_, i) => (i * 5 + 17) & 0xff);
const keyPath = join(dir, "k.hex"); writeFileSync(keyPath, Buffer.from(sk).toString("hex"));
const coKeyPath = join(dir, "co.hex"); writeFileSync(coKeyPath, Buffer.from(new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff)).toString("hex"));
const payloadPath = join(dir, "p.bin"); writeFileSync(payloadPath, new Uint8Array([1, 2, 3]));
const signArgs = (out: string): string[] => ["sign", "--payload", payloadPath, "--key", keyPath, "--issuer", "s828-cli", "--counter", "1",
  "--bundle-version", "0", "--nonce", "11".repeat(16), "--timestamp", "2026-11-26T00:00:00Z", "--output", out];

test("S828-B1 CLI sign WITHOUT --stream-id fails with a clear error naming --stream-id and writes no receipt", () => {
  const out = join(dir, "no-stream.cose");
  const r = run(signArgs(out));
  console.log(`S828-B1 | exit ${String(r.code)} | ${r.err.trim().slice(0, 160)}`);
  assert.notEqual(r.code, 0, "sign without a stream ID exited 0");
  assert.match(r.err, /--stream-id/, "the error does not name --stream-id");
  assert.equal(existsSync(out), false, "a receipt was written without a stream ID");
});

test("S828-B2 CLI sign WITH --stream-id writes a receipt carrying exactly that stream ID", () => {
  const out = join(dir, "stream.cose");
  const r = run([...signArgs(out), "--stream-id", "s828-cli-sequence"]);
  assert.equal(r.code, 0, `sign with a stream ID failed: ${r.err}`);
  assert.equal(parseProtectedHeaders(parseCoseSign1(new Uint8Array(readFileSync(out))).protectedHeaders).streamId, "s828-cli-sequence");
});

const coArgs = (input: string, out: string): string[] => ["cosign", "--input", input, "--key", coKeyPath, "--issuer", "s828-co", "--output", out];
const multi = (streamId: string | undefined): string => {
  const p = join(dir, `multi-${streamId ?? "none"}.cose`);
  writeFileSync(p, issueMultiSignerAttestation({ issuerId: "s828-cli", keyVersion: 0, secretKey: sk, publicKey: ed25519PublicKey(sk),
    nonce: new Uint8Array(16).fill(0x22), counter: 2n, timestamp: "2026-11-26T00:00:00Z", bundleVersion: 0, payload: new Uint8Array([4]),
    ...(streamId === undefined ? {} : { streamId }) }));
  return p;
};

test("S828-B3 CLI cosign on an input that carries NO stream ID fails with a clear error naming the stream ID and writes nothing", () => {
  const out = join(dir, "co-none.cose");
  const r = run(coArgs(multi(undefined), out));
  console.log(`S828-B3 | exit ${String(r.code)} | ${r.err.trim().slice(0, 160)}`);
  assert.notEqual(r.code, 0, "cosign of a stream-less envelope exited 0");
  assert.match(r.err, /stream ID/i, "the error does not name the stream ID");
  assert.equal(existsSync(out), false, "a cosigned receipt was written for a stream-less envelope");
});

test("S828-B4 CLI cosign on an input WITH a stream ID writes a cosigned receipt carrying that same stream ID", () => {
  const out = join(dir, "co-stream.cose");
  const r = run(coArgs(multi("s828-co-sequence"), out));
  assert.equal(r.code, 0, `cosign failed: ${r.err}`);
  assert.equal(parseProtectedHeaders(parseCoseSign(new Uint8Array(readFileSync(out))).bodyProtectedHeaders).streamId, "s828-co-sequence");
});
