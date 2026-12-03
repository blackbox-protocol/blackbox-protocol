// SPDX-License-Identifier: Apache-2.0
//
// Internal test-introspection surface for the file-backed replay tracker.
//
// Houses the trivial leaf constants and path helpers shared by the tracker
// implementation ("./replay-tracker-file.ts") and the in-tree test suite,
// together with the `_INTERNALS` introspection bundle.
//
// This module is deliberately NOT exposed by any supported package `exports`
// subpath. Tests reach `_INTERNALS` via a direct workspace-source import; an
// external consumer cannot reach it, because `_INTERNALS` is therefore NOT a
// runtime export of the supported "@blackbox/core/replay-tracker-file"
// entrypoint. Physical presence of the emitted file inside the packed tarball
// does not constitute public API membership.

// CONTINUOUS-1 Phase 4: version 2 keys scopes by encodeReplayScope (unambiguous) and carries an `unmigratable` list; version 1
// (GREEN-12 and before) keyed them by the ambiguous serializeReplayScope and is migrated atomically on first use.
export const STATE_FILE_VERSION = 2;
export const LEGACY_STATE_FILE_VERSION = 1;
// Retained for introspection only: the tracker is deadline-based since R3 (see lockDeadlineMs).
export const DEFAULT_MAX_LOCK_RETRIES = 100;
export const DEFAULT_LOCK_RETRY_DELAY_MS = 10;
export const DEFAULT_STALE_LOCK_THRESHOLD_MS = 30_000;
export const DEFAULT_LOCK_DEADLINE_MS = 60_000;

export function tmpPath(p: string): string {
  return `${p}.tmp`;
}

export function lockPath(p: string): string {
  return `${p}.lock`;
}

/**
 * Test-introspection bundle. Not part of the public API surface and not
 * reachable through any supported package subpath. Behavioral introspection
 * only; the stable contract is the `ReplayTracker` interface returned by
 * `createFileBackedReplayTracker`.
 */
export const _INTERNALS = {
  STATE_FILE_VERSION,
  DEFAULT_MAX_LOCK_RETRIES,
  DEFAULT_LOCK_RETRY_DELAY_MS,
  DEFAULT_STALE_LOCK_THRESHOLD_MS,
  DEFAULT_LOCK_DEADLINE_MS,
  tmpPath,
  lockPath,
} as const;
