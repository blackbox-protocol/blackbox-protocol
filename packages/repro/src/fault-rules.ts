// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Callback-fault classification for the public self-run runner: the registered LF2 rule
// (LF2 pre-registration amendments A5, A7 and A9), the same logic the official LF2 runner applies.
// The ROLE decides first: any issuer-side fault is an adapter fault (5b ERROR), whatever its reason label.
// Mode "A7": holder-side HOLDER_KEY_ABSENT / KEY_TYPE_OUTSIDE_PROFILE -> 4b NOT_SUPPORTED.
// Mode "A9": the absent-key code is KEY_ABSENT (HOLDER_KEY_ABSENT is then an unknown code -> 5b). If EVERY fault is holder KEY_ABSENT
// -> 4c DELEGATED_TO_CALLER (counted apart, neither pass nor fail). Any KEY_TYPE_OUTSIDE_PROFILE in the set -> 4b NOT_SUPPORTED.
export type FaultRule = "5a" | "4b" | "4c" | "5b";
export type FaultMode = "A7" | "A9";
export function classifyFaults(faults: readonly unknown[], libVerdict: string | null, mode: FaultMode = "A9"): FaultRule {
  const absentCode = mode === "A9" ? "KEY_ABSENT" : "HOLDER_KEY_ABSENT";
  const r = (f: unknown): { role?: unknown; reason?: unknown } => (f !== null && typeof f === "object" ? f as { role?: unknown; reason?: unknown } : {});
  const absent = (f: unknown): boolean => r(f).role === "holder" && r(f).reason === absentCode;
  const outsideProfile = (f: unknown): boolean => r(f).role === "holder" && r(f).reason === "KEY_TYPE_OUTSIDE_PROFILE";
  if (faults.length === 0) throw new Error("classifyFaults: empty fault set (A9-01)");
  if (libVerdict === "ERROR") return "5a";
  if (faults.every((f) => absent(f) || outsideProfile(f))) {
    if (mode === "A9" && faults.every(absent)) return "4c";
    return "4b";
  }
  return "5b";
}
