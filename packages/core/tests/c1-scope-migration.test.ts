// SPDX-License-Identifier: Apache-2.0
// CONTINUOUS-1 Phase 4 (Chair C12-C): an unambiguous replay-scope key, and an atomic, versioned migration of the file-backed
// tracker's stored state. This is a STORED-STATE migration, not a receipt format change. Rows: the pinned C12-C collision (cross-scope
// interference; not an authorization bypass); a property test over identifiers with ':', '|', the escape and length characters,
// empty strings and non-ASCII; migration of a GREEN-12-format state file written by the fa3c0aa tracker
// (fixtures/c1-green12-tracker-state.json); an ambiguous legacy record (unmigratable, its scopes fail closed, old state intact); an
// interrupted migration (crash between write and rename); an unknown future version; and a check that no code path clears or
// truncates replay state during migration. API read through module namespaces so each row fails on its own on fa3c0aa.
// Written BEFORE the change; run on an unmodified fa3c0aa extraction first.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as nodeFs from "node:fs";
import { copyFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import * as scopeModule from "../src/replay-tracker.ts";
import { createInMemoryReplayTracker } from "../src/replay-tracker.ts";
import { createFileBackedReplayTracker } from "../src/replay-tracker-file.ts";
import type { FsLike } from "../src/replay-tracker-file.ts";
import type { ReplayScope } from "../src/types.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "fixtures", "c1-green12-tracker-state.json");
const S = scopeModule as unknown as Record<string, unknown>;
function encode(s: ReplayScope): string {
  const f = S["encodeReplayScope"];
  assert.equal(typeof f, "function", "encodeReplayScope is not exported by replay-tracker.ts");
  return (f as (s: ReplayScope) => string)(s);
}
function decode(k: string): ReplayScope {
  const f = S["decodeReplayScope"];
  assert.equal(typeof f, "function", "decodeReplayScope is not exported by replay-tracker.ts");
  return (f as (k: string) => ReplayScope)(k);
}
const sc = (issuerId: string, keyVersion: number, streamId: string): ReplayScope => ({ issuerKeyId: { issuerId, keyVersion }, streamId });
const n = (b: number): Uint8Array => new Uint8Array(16).fill(b);
const X = sc("a:1|b", 2, "s");
const Y = sc("a", 1, "b:2|s");
const work = (): string => mkdtempSync(join(tmpdir(), "c1-mig-"));
const fixtureCopy = (): string => { const p = join(work(), "state.json"); copyFileSync(FIXTURE, p); return p; };
type Stored = { version: number; scopes: Array<{ key: string; nonces: string[]; maxCounter: string | null }>; unmigratable?: Array<{ key: string; nonces: string[]; maxCounter: string | null }> };
const stored = (p: string): Stored => JSON.parse(readFileSync(p, "utf8")) as Stored;
const nonceCount = (s: Stored): number => s.scopes.reduce((a, x) => a + x.nonces.length, 0) + (s.unmigratable ?? []).reduce((a, x) => a + x.nonces.length, 0);
const r = (t: { recordReplayAttempt: (s: ReplayScope, n: Uint8Array, c: bigint) => unknown }, s: ReplayScope, b: number, c: bigint): string => {
  try { const x = t.recordReplayAttempt(s, n(b), c) as { accepted: boolean; reason?: string }; return x.accepted ? "ACCEPTED" : `REJECTED:${x.reason}`; } catch (e) { return `THREW:${(e as Error).name}`; }
};

test("C1-23 the pinned C12-C collision: (\"a:1|b\", 2, \"s\") and (\"a\", 1, \"b:2|s\") are distinct scopes with distinct keys and distinct replay records", () => {
  assert.notEqual(encode(X), encode(Y));
  for (const [kind, t] of [["in-memory", createInMemoryReplayTracker()], ["file-backed", createFileBackedReplayTracker(join(work(), "s.json"))]] as const) {
    assert.equal(r(t, X, 0x11, 1n), "ACCEPTED", `${kind}: X`);
    assert.equal(r(t, Y, 0x11, 1n), "ACCEPTED", `${kind}: the same nonce in the distinct scope Y is not a replay of X`);
    assert.equal(r(t, X, 0x11, 2n), "REJECTED:NONCE_REPLAYED", `${kind}: X replay`);
    assert.equal(r(t, Y, 0x12, 0n), "REJECTED:COUNTER_ROLLBACK", `${kind}: Y keeps its own watermark (1), not X's`);
  }
});

test("C1-24 property: over identifiers with ':', '|', digits, the escape/length characters, empty strings and non-ASCII, distinct tuples never collide, equal tuples always match, decode inverts encode", () => {
  const parts = ["", ":", "|", "\\", "0", "1:", "2|", "a", "é", "𝟘", "\u0000", "s2|", "3:abc", "|:|", "a:1|b", "b:2|s"];
  let seed = 0x9e3779b9 | 0;
  const rnd = (k: number): number => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) % k; };
  const word = (): string => { let s = ""; const m = rnd(4); for (let i = 0; i < m; i++) s += parts[rnd(parts.length)]; return s; };
  const seen = new Map<string, string>();
  for (let i = 0; i < 3000; i++) {
    const t = sc(word() || "i", rnd(4), word());
    const id = JSON.stringify([t.issuerKeyId.issuerId, t.issuerKeyId.keyVersion, t.streamId]);
    const k = encode(t);
    assert.equal(encode(sc(t.issuerKeyId.issuerId, t.issuerKeyId.keyVersion, t.streamId)), k, "equal tuples, same key");
    const prev = seen.get(k);
    assert.ok(prev === undefined || prev === id, `collision: ${prev} and ${id} -> ${k}`);
    seen.set(k, id);
    assert.deepEqual(decode(k), t, "decode(encode(t)) === t");
  }
  assert.ok(seen.size > 500, `only ${seen.size} distinct tuples generated`);
});

test("C1-25 migration of a GREEN-12-format (fa3c0aa) state file: version 2 after the first attempt; every uniquely migrated scope keeps its nonces and counter watermark", () => {
  const p = fixtureCopy();
  const t = createFileBackedReplayTracker(p);
  assert.equal(r(t, sc("issuer-a", 0, "stream-1"), 0x01, 8n), "REJECTED:NONCE_REPLAYED", "a fa3c0aa nonce is still a replay");
  const after = stored(p);
  assert.equal(after.version, 2, "the state file was not migrated");
  assert.equal(r(t, sc("issuer-a", 0, "stream-1"), 0x09, 6n), "REJECTED:COUNTER_ROLLBACK", "the fa3c0aa watermark (7) survived");
  assert.equal(r(t, sc("issuer-b", 3, "x:y"), 0x03, 5n), "REJECTED:NONCE_REPLAYED");
  assert.equal(r(t, sc("i|j", 0, "s"), 0x04, 5n), "REJECTED:NONCE_REPLAYED");
  assert.equal(r(t, sc("issuer-a", 0, "stream-1"), 0x0a, 9n), "ACCEPTED", "a fresh claim after migration");
  assert.ok(after.scopes.every((s) => decode(s.key) !== undefined), "a migrated key does not decode");
});

test("C1-26 the ambiguous legacy record (fa3c0aa's merged X/Y record): marked unmigratable, both scopes FAIL CLOSED, the record and its nonces are kept", () => {
  const p = fixtureCopy();
  const before = stored(p);
  const t = createFileBackedReplayTracker(p);
  assert.equal(r(t, X, 0x21, 50n), "REJECTED:REPLAY_TRACKER_UNAVAILABLE", "X resolves to the unmigratable record");
  assert.equal(r(t, Y, 0x22, 51n), "REJECTED:REPLAY_TRACKER_UNAVAILABLE", "Y resolves to the unmigratable record");
  const after = stored(p);
  const u = after.unmigratable ?? [];
  assert.equal(u.length, 1, "unmigratable count");
  assert.equal(u[0]?.key, "a:1|b:2|s");
  assert.deepEqual(u[0]?.nonces, before.scopes.find((s) => s.key === "a:1|b:2|s")?.nonces, "the record's nonces were dropped or changed");
  assert.equal(u[0]?.maxCounter, "11");
  assert.equal(after.scopes.some((s) => s.key === "a:1|b:2|s"), false, "carried forward under a key");
});

/** A real-filesystem facade whose renameSync of the state temp file fails once, as a crash between write and rename would leave it. */
function crashingFs(log: string[]): FsLike {
  let armed = true;
  return {
    existsSync: (q) => nodeFs.existsSync(q), readFileSync: (q, e) => nodeFs.readFileSync(q, e), writeFileSync: (q, d) => { log.push(`write ${q}`); nodeFs.writeFileSync(q, d); },
    openSync: (q, f) => nodeFs.openSync(q, f), writeSync: (fd, d) => nodeFs.writeSync(fd, d), fsyncSync: (fd) => nodeFs.fsyncSync(fd), closeSync: (fd) => nodeFs.closeSync(fd),
    unlinkSync: (q) => { log.push(`unlink ${q}`); nodeFs.unlinkSync(q); },
    renameSync: (a, b) => { if (armed && a.endsWith(".tmp")) { armed = false; throw Object.assign(new Error("simulated crash before rename"), { code: "EIO" }); } log.push(`rename ${a} -> ${b}`); nodeFs.renameSync(a, b); },
    mkdirSync: (q, o) => { nodeFs.mkdirSync(q, o); }, linkSync: (a, b) => nodeFs.linkSync(a, b), readdirSync: (q) => nodeFs.readdirSync(q),
  };
}

test("C1-27 an interrupted migration (crash between write and rename): the old state file is byte-identical and the tracker FAILS CLOSED; a later attempt completes it", () => {
  const p = fixtureCopy();
  const bytes = readFileSync(p);
  const log: string[] = [];
  const t = createFileBackedReplayTracker(p, { _fs: crashingFs(log) } as never);
  const out = r(t, sc("issuer-a", 0, "stream-1"), 0x31, 20n);
  assert.ok(out === "REJECTED:REPLAY_TRACKER_UNAVAILABLE" || out.startsWith("THREW:"), `an interrupted migration authorized: ${out}`);
  assert.deepEqual(readFileSync(p), bytes, "the old state changed");
  const t2 = createFileBackedReplayTracker(p);
  assert.equal(r(t2, sc("issuer-a", 0, "stream-1"), 0x01, 21n), "REJECTED:NONCE_REPLAYED", "after the retry the fa3c0aa nonce is still a replay");
  assert.equal(stored(p).version, 2);
});

test("C1-28 a state file with an unknown future version fails closed and is left unchanged", () => {
  const p = join(work(), "state.json");
  writeFileSync(p, JSON.stringify({ version: 3, scopes: [], unmigratable: [], future: true }));
  const bytes = readFileSync(p);
  const t = createFileBackedReplayTracker(p);
  const out = r(t, sc("issuer-a", 0, "stream-1"), 0x41, 1n);
  assert.ok(out === "REJECTED:REPLAY_TRACKER_UNAVAILABLE" || out.startsWith("THREW:"), `unknown version authorized: ${out}`);
  assert.deepEqual(readFileSync(p), bytes);
});

test("C1-29 no code path clears or truncates replay state as part of migration: every published state keeps every fa3c0aa nonce; the state file is never unlinked or emptied", () => {
  const p = fixtureCopy();
  const before = stored(p);
  const legacyNonces = new Set(before.scopes.flatMap((s) => s.nonces));
  const published: Stored[] = [];
  const log: string[] = [];
  const fs: FsLike = {
    ...crashingFs(log),
    renameSync: (a, b) => { if (b === p) published.push(JSON.parse(nodeFs.readFileSync(a, "utf8")) as Stored); log.push(`rename ${a} -> ${b}`); nodeFs.renameSync(a, b); },
  };
  const t = createFileBackedReplayTracker(p, { _fs: fs } as never);
  r(t, sc("issuer-b", 3, "x:y"), 0x51, 9n);
  r(t, X, 0x52, 60n);
  assert.ok(published.length >= 1, "nothing was published");
  for (const s of published) {
    const all = new Set([...s.scopes.flatMap((x) => x.nonces), ...(s.unmigratable ?? []).flatMap((x) => x.nonces)]);
    for (const nn of legacyNonces) assert.ok(all.has(nn), `a published state dropped nonce ${nn}`);
    assert.ok(nonceCount(s) >= nonceCount(before));
  }
  assert.equal(log.some((l) => l === `unlink ${p}`), false, "the state file was unlinked");
  assert.equal(log.some((l) => l === `write ${p}`), false, "the state file was written in place");
});
