// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. LF8 arm auth0-mdl: @auth0/mdl 3.0.1 Verifier.verify on BBP-MDOC-ISSUERAUTH-CORPUS-v1
// (items/launch/LF8-MDOC-ADAPTERS-PREREG.md). Adapter-performed (printed): the DeviceResponse wrapper with docType = expectedDocType,
// and an onCheck callback that drops the DEVICE_AUTH category only (out of corpus scope); every other check goes to the library's
// default callback, which throws on FAILED. Clock: run under freeze-date.mjs (section 4); the line reports which clock was seen.
import { Verifier } from "@auth0/mdl";
import { cborArray, cborMap, cborText, cborUint, emit, loadCase } from "./lf8-common.mjs";

const c = loadCase();
const dr = cborMap([[cborText("version"), cborText("1.0")], [cborText("documents"), cborArray([cborMap([[cborText("docType"), cborText(c.ctx.expectedDocType)], [cborText("issuerSigned"), c.issuerSigned]])])], [cborText("status"), cborUint(0)]]);
const dropped = [];
const passed = { trustAnchorSha256: c.trustAnchorSha256, expectedDocType: c.ctx.expectedDocType, currentTimestamp: c.ctx.currentTimestamp, droppedCategory: "DEVICE_AUTH" };
const extra = { clockSeen: new Date().toISOString(), clockFrozen: globalThis.__bbFrozenNow ?? null };
const base = { adapterId: "auth0-mdl", library: "@auth0/mdl", version: "3.0.1", passed };
try {
  await new Verifier([c.ctx.iacaPem]).verify(new Uint8Array(dr), { onCheck: (item, original) => { if (item.category === "DEVICE_AUTH") { dropped.push(item.id); return; } original(item); } });
  emit(c, { ...base, verdict: "ACCEPT", extra: { ...extra, droppedDeviceAuthChecks: dropped } });
} catch (e) {
  const lib = e?.constructor?.name === "MDLError" || e?.constructor?.name === "MDLParseError";
  emit(c, { ...base, verdict: "REJECT", error: e, libraryErrorClass: lib, throughLibrary: true, extra: { ...extra, droppedDeviceAuthChecks: dropped, libraryCheckId: e?.code ?? null } });
}
