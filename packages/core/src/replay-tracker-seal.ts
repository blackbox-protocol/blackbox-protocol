// SPDX-License-Identifier: Apache-2.0
// GREEN-12 Item 2 (C11-b): construction of PROTECTED replay tracker instances. Internal module: no package subpath exposes it.
//
// It approves nothing. Approval is a module-private WeakMap inside each factory module (replay-tracker.ts for the in-memory
// tracker, replay-tracker-file.ts for the file-backed tracker); no function anywhere writes to those maps except the factory
// that just built the instance. This module only builds the frozen instance and gives the factories intrinsics captured at
// module load, so a later change to `Object.freeze` or `WeakMap.prototype.get` cannot change what they do.

import type { ReplayTracker } from "./types.ts";

export type RecordReplayAttempt = ReplayTracker["recordReplayAttempt"];

// Intrinsics read ONCE at module load into a frozen module-private record. The capture is one PURE-annotated call, so a bundle
// that uses no tracker (for example the referee honesty kit) drops it and its bytes are unchanged.
const I = /* @__PURE__ */ (() => {
  const call = Function.prototype.call;
  return Object.freeze({
    freeze: Object.freeze,
    create: Object.create,
    define: Object.defineProperty,
    // uncurried: bound at load, so a later edit of WeakMap.prototype cannot redirect them
    wmGet: call.bind(WeakMap.prototype.get) as (m: WeakMap<object, unknown>, k: unknown) => unknown,
    wmSet: call.bind(WeakMap.prototype.set) as (m: WeakMap<object, unknown>, k: object, v: unknown) => unknown,
  });
})();

/** `m.get(k)` through the load-time capture of WeakMap.prototype.get. */
export function weakMapGet<V>(m: WeakMap<object, V>, k: unknown): V | undefined {
  return I.wmGet(m as WeakMap<object, unknown>, k) as V | undefined;
}

/** `m.set(k, v)` through the load-time capture of WeakMap.prototype.set. */
export function weakMapSet<V>(m: WeakMap<object, V>, k: object, v: V): void {
  I.wmSet(m as WeakMap<object, unknown>, k, v);
}

/** A frozen prototype for one tracker kind (distinct from Object.prototype; carries only a toStringTag). */
export function trackerPrototype(tag: string): object {
  const proto = I.create(Object.prototype) as object;
  I.define(proto, Symbol.toStringTag, { value: tag, writable: false, enumerable: false, configurable: false });
  return I.freeze(proto);
}

/**
 * A frozen tracker instance on `proto` whose `recordReplayAttempt` is `fn` as an own, non-writable, non-configurable property.
 * The caller (a factory) must capture `fn` in its own registry; the freeze is the second layer, the capture carries the guarantee.
 */
export function sealReplayTracker(proto: object, fn: RecordReplayAttempt): ReplayTracker {
  const t = I.create(proto) as ReplayTracker;
  I.define(t, "recordReplayAttempt", { value: fn, writable: false, enumerable: true, configurable: false });
  return I.freeze(t);
}
