// SPDX-License-Identifier: Apache-2.0
// SCHEMA.cddl against actual receipt bytes, using the pinned CDDL validator:
//   anweiss/cddl CLI 0.10.7, always addressed by its immutable image digest (IMAGE below), never by tag.
//   (Freeze-6 amendment 21: 0.10.5 accepted malformed COSE_Sign signer blocks and could not check the tag-18 form.)
// Command, per fixture (the repository root mounted read-only as /work):
//   docker run --rm -v "<repo>:/work:ro" -w /work <IMAGE> validate --cddl SCHEMA.cddl --cbor <fixture>
//
// The validator's exit code is NOT used: it returns 0 for rejected input too. A fixture counts as
// accepted only on `Validation of "<fixture>" is successful` with no `[ERROR]` and no failure line, and as
// rejected only on `Validation of "<fixture>" failed` with no success line. Any other output fails.
//
// Fixtures are raw .cbor files (see cddl-fixtures.ts). The valid set is rebuilt from the current issuer and
// compared byte for byte, so a change to the receipt format shows up here even when the validator is absent,
// and the bytes the validator sees are the bytes the issuer emits today.
//
// This test never pulls the image. If Docker is not running or the pinned image is not already present
// locally, the validator cases are SKIPPED with that reason (never reported as passing). Set
// BB_REQUIRE_CDDL_VALIDATOR=1 to make that condition a failure instead of a skip.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  FIXTURE_DIR,
  FIXTURE_DIR_REL,
  INVALID_FIXTURES,
  buildInvalidFixtures,
  buildValidFixtures,
} from "./cddl-fixtures.ts";

export const IMAGE =
  "ghcr.io/anweiss/cddl-cli@sha256:b08fae05983c01009a0929ddd6fa1c1cbdd8738493d629caa3a14b1703376a25";
const VALIDATOR = `anweiss/cddl 0.10.7 (${IMAGE})`;
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const REQUIRE = process.env["BB_REQUIRE_CDDL_VALIDATOR"] === "1";

export type Outcome = "accepted" | "rejected" | "indeterminate";

/** Classifies validator output for one fixture. Fails closed: anything unexpected is "indeterminate". */
export function classify(output: string, fixture: string): Outcome {
  const ok = output.includes(`Validation of "${fixture}" is successful`);
  const failedLine = output.includes(`Validation of "${fixture}" failed`);
  const anyError = /\[ERROR\]|Validation of .* failed/.test(output);
  if (ok && !anyError) return "accepted";
  if (failedLine && !ok) return "rejected";
  return "indeterminate";
}

/** Null when the pinned image is present locally; otherwise the reason. Never pulls. */
function validatorProblem(): string | null {
  const r = spawnSync("docker", ["image", "inspect", "--format", "{{.Id}}", IMAGE], {
    encoding: "utf8",
    timeout: 60_000,
    windowsHide: true,
  });
  if (r.error) return `docker CLI not runnable: ${r.error.message}`;
  if (r.status !== 0) {
    const line1 = `${r.stderr ?? ""}${r.stdout ?? ""}`.trim().split(/\r?\n/).filter((l) => l.trim() !== "" && l.trim() !== "[]")[0];
    return `pinned image not present locally or Docker engine not running: ${line1 ?? `exit ${String(r.status)}`}`;
  }
  return null;
}

function runValidator(fixture: string): { output: string; status: number | null } {
  const r = spawnSync(
    "docker",
    ["run", "--rm", "-v", `${REPO_ROOT}:/work:ro`, "-w", "/work", IMAGE, "validate", "--cddl", "SCHEMA.cddl", "--cbor", fixture],
    { encoding: "utf8", timeout: 180_000, windowsHide: true },
  );
  if (r.error) throw r.error;
  return { output: `${r.stdout ?? ""}${r.stderr ?? ""}`, status: r.status };
}

const readFixture = (name: string): Uint8Array => new Uint8Array(readFileSync(join(FIXTURE_DIR, `${name}.cbor`)));
const rel = (name: string): string => `${FIXTURE_DIR_REL}/${name}.cbor`;

const VALID_NAMES = [...buildValidFixtures().keys()];
const committedValid = new Map(VALID_NAMES.map((n) => [n, readFixture(n)] as const));

// ---- always run (no validator needed) -------------------------------------------------------------

test("cddl fixtures: the fixture folder holds exactly the named valid and invalid fixtures", () => {
  const expected = [...VALID_NAMES, ...INVALID_FIXTURES.map((x) => x.name)].map((n) => `${n}.cbor`).sort();
  const actual = readdirSync(FIXTURE_DIR).sort();
  assert.deepEqual(actual, expected);
});

test("cddl fixtures: every valid fixture equals what the current issuer emits, byte for byte", () => {
  const rebuilt = buildValidFixtures(committedValid);
  for (const name of VALID_NAMES) {
    assert.deepEqual(
      rebuilt.get(name),
      committedValid.get(name),
      `${name}: the issuer's output no longer matches the committed fixture; regenerate with cddl-fixtures.ts --write and re-run the validator`,
    );
  }
});

test("cddl fixtures: every invalid fixture is exactly its named defect applied to its valid base", () => {
  const rebuilt = buildInvalidFixtures(committedValid);
  for (const x of INVALID_FIXTURES) {
    const bytes = readFixture(x.name);
    assert.deepEqual(rebuilt.get(x.name), bytes, `${x.name} (${x.defect}) does not match its construction from ${x.base}`);
    assert.notDeepEqual(bytes, committedValid.get(x.base), `${x.name} is identical to its valid base`);
  }
});

test("cddl output classification fails closed", () => {
  const f = "packages/core/tests/fixtures/cddl/a.cbor";
  assert.equal(classify(`[INFO] Validation of "${f}" is successful\n`, f), "accepted");
  assert.equal(classify(`[ERROR] Validation of "${f}" failed: object missing key\n`, f), "rejected");
  assert.equal(classify(`[ERROR] Validation of "${f}" failed: error parsing CDDL: x\n`, f), "rejected");
  // A success line next to any error line is not a pass.
  assert.equal(classify(`[INFO] Validation of "${f}" is successful\n[ERROR] something\n`, f), "indeterminate");
  // An error that does not name this fixture (for example a schema that does not parse) is not a rejection of it.
  assert.equal(classify(`[ERROR] error parsing CDDL: unexpected token\n`, f), "indeterminate");
  // A verdict about another file says nothing about this one.
  assert.equal(classify(`[INFO] Validation of "other.cbor" is successful\n`, f), "indeterminate");
  assert.equal(classify(`[ERROR] Validation of "other.cbor" failed: x\n`, f), "indeterminate");
  assert.equal(classify("", f), "indeterminate");
});

// ---- pinned validator ------------------------------------------------------------------------------

const problem = validatorProblem();
const skipReason =
  problem !== null && !REQUIRE
    ? `BLOCKED-ENVIRONMENT: pinned CDDL validator ${VALIDATOR} unavailable offline: ${problem}`
    : false;

test("SCHEMA.cddl accepts every valid receipt fixture (pinned validator)", { skip: skipReason, timeout: 1_800_000 }, async (t) => {
  if (problem !== null) assert.fail(`BB_REQUIRE_CDDL_VALIDATOR=1 and the pinned validator ${VALIDATOR} is unavailable: ${problem}`);
  for (const name of VALID_NAMES) {
    await t.test(name, () => {
      const { output, status } = runValidator(rel(name));
      assert.equal(classify(output, rel(name)), "accepted", `${name} (docker exit ${String(status)}):\n${output}`);
    });
  }
});

test("SCHEMA.cddl rejects every malformed receipt fixture (pinned validator)", { skip: skipReason, timeout: 1_800_000 }, async (t) => {
  if (problem !== null) assert.fail(`BB_REQUIRE_CDDL_VALIDATOR=1 and the pinned validator ${VALIDATOR} is unavailable: ${problem}`);
  for (const x of INVALID_FIXTURES) {
    await t.test(`${x.name}: ${x.defect}`, () => {
      const { output, status } = runValidator(rel(x.name));
      assert.equal(classify(output, rel(x.name)), "rejected", `${x.name} (docker exit ${String(status)}):\n${output}`);
    });
  }
});
