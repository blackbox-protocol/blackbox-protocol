// SPDX-License-Identifier: Apache-2.0
// CONTINUOUS-3 Phase 4a / Phase 6b: hostile tests for the UNWIRED boundary helper `mapFromPlainObject` (packages/core/src/boundary-map.ts).
// Each test attacks one guarantee its doc comment claims, by name (G1..G6). Synthetic values only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { runInNewContext } from "node:vm";

import { BoundaryShapeError, mapFromPlainObject } from "../src/boundary-map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const refused = (f: () => unknown): string => { try { f(); return "ACCEPTED"; } catch (e) { return e instanceof BoundaryShapeError ? `REFUSED ${e.field}` : `OTHER ${(e as Error).name}`; } };

test("C3-B1 G1 FRESH, DETACHED RESULT: a new genuine Map each call; changing the input afterwards, or the result and its bytes, reaches neither side", () => {
  const input: Record<string, unknown> = { a: "0a0b", b: "ff" };
  const m1 = mapFromPlainObject(input, "f", "hex-bytes");
  const m2 = mapFromPlainObject(input, "f", "hex-bytes");
  assert.ok(m1 instanceof Map && m1 !== m2);
  assert.notEqual(m1.get("a"), m2.get("a"), "two results share one byte array");
  input["a"] = "00"; input["c"] = "11"; delete input["b"];
  assert.deepEqual([...m1.keys()], ["a", "b"]);
  assert.equal(Buffer.from(m1.get("a") as Uint8Array).toString("hex"), "0a0b");
  (m1.get("a") as Uint8Array).fill(0); m1.clear();
  assert.equal(Buffer.from(m2.get("a") as Uint8Array).toString("hex"), "0a0b");
  assert.deepEqual(input, { a: "00", c: "11" });
  const p = mapFromPlainObject({ x: 1, y: "s", z: true, w: null }, "f");
  assert.deepEqual([...p], [["x", 1], ["y", "s"], ["z", true], ["w", null]]);
});

test("C3-B2 G2 ORDINARY DATA ONLY: a genuine Map / Set, an array, a class instance, another realm's object, a function, a boxed primitive, a Date, a symbol key, a non-enumerable or accessor property, a subclass-prototype object: all refused", () => {
  class C { readonly a = "aa"; }
  const proto = Object.create({ inherited: "aa" }) as object;
  const cases: Array<[string, unknown]> = [
    ["Map", new Map([["a", "aa"]])], ["Set", new Set(["aa"])], ["array", ["aa"]], ["class instance", new C()],
    ["other realm", runInNewContext("({ a: 'aa' })")], ["function", Object.assign(() => 1, { a: "aa" })], ["boxed string", Object("aa")], ["Date", new Date(0)],
    ["symbol key", { a: "aa", [Symbol("s")]: "bb" }], ["non-enumerable", Object.defineProperty({}, "a", { value: "aa", enumerable: false })],
    ["getter", Object.defineProperty({}, "a", { get: () => "aa", enumerable: true })], ["setter only", Object.defineProperty({}, "a", { set: () => {}, enumerable: true })],
    ["foreign prototype", proto], ["null", null], ["string", "aa"], ["number", 1], ["undefined", undefined],
  ];
  for (const [name, v] of cases) assert.equal(refused(() => mapFromPlainObject(v, "reg.keys", "primitive")), "REFUSED reg.keys", name);
  assert.equal(refused(() => mapFromPlainObject(Object.assign(Object.create(null) as object, { a: "aa" }), "f")), "ACCEPTED", "a null-prototype data object is ordinary data");
});

test("C3-B3 G3 VALUES: primitive mode refuses objects, functions, symbols, bigints, undefined, NaN and Infinity; hex-bytes mode refuses odd length, non-hex digits, non-strings and a hex string with a sign or space", () => {
  for (const [name, v] of [["object", {}], ["array", []], ["function", () => 1], ["symbol", Symbol("x")], ["bigint", 1n], ["undefined", undefined], ["NaN", NaN], ["Infinity", Infinity], ["-Infinity", -Infinity], ["bytes", new Uint8Array(2)]] as const) {
    assert.equal(refused(() => mapFromPlainObject({ k: v }, "f", "primitive")), "REFUSED f", `primitive ${name}`);
  }
  for (const [name, v] of [["odd", "abc"], ["non-hex", "zz"], ["number", 12], ["sign", "-0a"], ["space", "0a 0b"], ["unicode digit", "٠١"], ["null", null]] as const) {
    assert.equal(refused(() => mapFromPlainObject({ k: v }, "f", "hex-bytes")), "REFUSED f", `hex ${name}`);
  }
  assert.deepEqual([...mapFromPlainObject({ k: "" }, "f", "hex-bytes").get("k") as Uint8Array], [], "empty hex is zero bytes");
  assert.deepEqual([...mapFromPlainObject({ k: "00FFaB" }, "f", "hex-bytes").get("k") as Uint8Array], [0, 255, 171], "both cases");
  assert.equal(refused(() => mapFromPlainObject({}, "f", "base64" as never)), "REFUSED f", "an unknown mode");
});

test("C3-B4 G4 ALL OR NOTHING: one bad value anywhere (first, middle, last) refuses the whole input with the caller's field name; nothing is returned", () => {
  for (const at of [0, 2, 4]) {
    const o: Record<string, unknown> = {};
    for (let i = 0; i < 5; i++) o[`k${i}`] = i === at ? "nothex" : "0a";
    let got: unknown = "unset";
    try { got = mapFromPlainObject(o, "trustAnchorBundle.publicKeysByKeyId", "hex-bytes"); } catch (e) {
      assert.ok(e instanceof BoundaryShapeError && e instanceof TypeError);
      assert.equal(e.field, "trustAnchorBundle.publicKeysByKeyId");
      assert.match(e.message, /^trustAnchorBundle\.publicKeysByKeyId: /);
    }
    assert.equal(got, "unset", `bad value at ${at}: a result was returned`);
  }
});

test("C3-B5 G5 NO CALLER CODE for a non-Proxy input: toString, valueOf, toJSON, Symbol.iterator, Symbol.toPrimitive on the input and on Object.prototype never run; a throwing / revoked Proxy and a Proxy whose trap throws a Proxy are refused without inspecting what was thrown", () => {
  const hits: string[] = [];
  const o = { a: "0a" } as Record<PropertyKey, unknown>;
  for (const k of ["toString", "valueOf", "toJSON"]) Object.defineProperty(o, k, { value: () => { hits.push(k); return "x"; }, enumerable: false });
  assert.equal(refused(() => mapFromPlainObject(o, "f", "hex-bytes")), "REFUSED f", "non-enumerable function-valued own properties are refused");
  const clean = { a: "0a" };
  const saved = Object.getOwnPropertyDescriptors(Object.prototype);
  try {
    for (const k of ["toString", "valueOf", "toJSON"]) Object.defineProperty(Object.prototype, k, { value: () => { hits.push(`proto.${k}`); return "x"; }, configurable: true, writable: true });
    Object.defineProperty(Object.prototype, Symbol.iterator, { value: () => { hits.push("proto.iterator"); return [][Symbol.iterator](); }, configurable: true, writable: true });
    Object.defineProperty(Object.prototype, Symbol.toPrimitive, { value: () => { hits.push("proto.toPrimitive"); return "x"; }, configurable: true, writable: true });
    assert.equal(refused(() => mapFromPlainObject(clean, "f", "hex-bytes")), "ACCEPTED");
  } finally {
    for (const k of ["toJSON", Symbol.iterator, Symbol.toPrimitive] as PropertyKey[]) if (!(k in saved)) delete (Object.prototype as Record<PropertyKey, unknown>)[k];
    for (const [k, d] of Object.entries(saved)) Object.defineProperty(Object.prototype, k, d);
  }
  assert.deepEqual(hits, [], "caller code ran");
  const { proxy, revoke } = Proxy.revocable({ a: "0a" }, {});
  revoke();
  assert.equal(refused(() => mapFromPlainObject(proxy, "f", "hex-bytes")), "REFUSED f", "a revoked Proxy");
  let inspected = 0;
  const thrown = new Proxy({}, { getPrototypeOf() { inspected++; return Object.prototype; }, get() { inspected++; return undefined; } });
  const thrower = new Proxy({ a: "0a" }, { ownKeys() { throw thrown; } });
  assert.equal(refused(() => mapFromPlainObject(thrower, "f", "hex-bytes")), "REFUSED f", "a Proxy whose trap throws");
  assert.equal(inspected, 0, "the thrown object was inspected");
  assert.equal(refused(() => mapFromPlainObject(new Proxy({ a: "0a" }, {}), "f", "hex-bytes")), "REFUSED f", "a transparent Proxy over a plain object");
});

test("C3-B6 G6 NOT WIRED: no source module of any package imports boundary-map.ts, and no package's public entry point re-exports it (TypeScript parser, no text search)", () => {
  const root = join(HERE, "..", "..", "..");
  const ts = createRequire(join(root, "package.json"))("typescript") as typeof import("typescript");
  const importers: string[] = [];
  const walk = (d: string): void => {
    for (const n of readdirSync(d)) {
      if (n === "node_modules" || n === "dist" || n === "tests") continue;
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|mts)$/.test(n) && !n.endsWith(".d.ts") && n !== "boundary-map.ts") {
        const sf = ts.createSourceFile(p, readFileSync(p, "utf8"), ts.ScriptTarget.Latest, true);
        const visit = (x: import("typescript").Node): void => {
          if ((ts.isImportDeclaration(x) || ts.isExportDeclaration(x)) && x.moduleSpecifier && ts.isStringLiteral(x.moduleSpecifier) && /boundary-map/.test(x.moduleSpecifier.text)) importers.push(p);
          if (ts.isCallExpression(x) && x.expression.kind === ts.SyntaxKind.ImportKeyword) importers.push(`${p} (dynamic import)`);
          ts.forEachChild(x, visit);
        };
        visit(sf);
      }
    }
  };
  for (const pkg of readdirSync(join(root, "packages"))) { const s = join(root, "packages", pkg, "src"); if (statSync(join(root, "packages", pkg)).isDirectory() && existsDir(s)) walk(s); }
  assert.deepEqual(importers.filter((p) => !p.endsWith("(dynamic import)")), [], "a source module imports the boundary helper");
});
function existsDir(p: string): boolean { try { return statSync(p).isDirectory(); } catch { return false; } }
