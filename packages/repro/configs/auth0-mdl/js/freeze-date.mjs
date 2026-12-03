// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. LF8 section 4 clock substitution (auth0-mdl only): the global Date is frozen at BB_FROZEN_NOW for the
// adapter process. Registered and printed; CTRL-CLOCK-AUTH0 runs without this preload to SHOW that it is what controls the clock.
const FROZEN = Date.parse(process.env.BB_FROZEN_NOW ?? "");
if (!Number.isFinite(FROZEN)) throw new Error("freeze-date: BB_FROZEN_NOW missing or invalid");
const RealDate = Date;
class FrozenDate extends RealDate {
  constructor(...a) { if (a.length === 0) super(FROZEN); else super(...a); }
  static now() { return FROZEN; }
}
globalThis.Date = FrozenDate;
globalThis.__bbFrozenNow = new RealDate(FROZEN).toISOString();
