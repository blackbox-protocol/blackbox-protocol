// SPDX-License-Identifier: Apache-2.0
// GREEN-10 Item 3 (R9-RULE: FAIL-CLOSED APPROVED, the Owner's separate explicit decision; representation option (b)): when a
// registry is supplied to P8 runExternalVerificationContract, FINALIZED requires the SIGNER-RELEVANT lineage to resolve (the
// signer's own chain of authority records to the root: every hop present, well-formed, unambiguous, ACTIVE, not revoked by the
// set). An unrelated defective or REVOKED record elsewhere does not deny (no collateral denial); the stored whole-registry
// lineageResolution keeps its true outcome and sessionAuthorityBasis is unchanged. Design: items\3-R9-design.md.
// Written BEFORE the change and run on unmodified code first (logs\i3-baseline.txt). Synthetic keys only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { ed25519PublicKey, issueAttestation, serializeKeyId } from "../src/index.ts";
import type { KeyId, TrustAnchorBundle } from "../src/index.ts";
import * as internal from "../src/internal.ts";
import { buildTrustAnchorRegistry, runExternalVerificationContract, sessionAuthorityBasis } from "../src/internal.ts";
import type { AuthorityLineageEdge, IssuerAuthorityNode, VerificationSession } from "../src/internal.ts";

const secret = (n: number): Uint8Array => new Uint8Array(32).map((_, i) => (i * 11 + n) & 0xff);
interface Key { readonly id: KeyId; readonly sk: Uint8Array; readonly pk: Uint8Array }
const key = (n: number, issuerId: string): Key => { const sk = secret(n); return { id: { issuerId, keyVersion: 0 }, sk, pk: ed25519PublicKey(sk) }; };
const ROOT = key(31, "r9-root");
const MID = key(32, "r9-mid");      // the signer's parent: ON the signer's chain
const SIGNER = key(33, "r9-signer");
const OTHER = key(34, "r9-other");  // a sibling branch under the root: NOT on the signer's chain
const KEYS = [ROOT, MID, SIGNER, OTHER];
const str = (k: Key): string => serializeKeyId(k.id);
const bundle = (revoked: Set<string> = new Set()): TrustAnchorBundle => ({
  bundleVersion: 1, authorizedIssuers: KEYS.map((k) => k.id), publicKeysByKeyId: new Map(KEYS.map((k) => [str(k), k.pk])), revokedKeyIds: revoked,
});
const node = (k: Key, status: "ACTIVE" | "REVOKED" = "ACTIVE", publicKeyHex = "00".repeat(32), bundleVersion = 1): IssuerAuthorityNode =>
  ({ issuerId: k.id.issuerId, keyVersion: 0, publicKeyHex, bundleVersion, status });
const edge = (p: Key, c: Key, bundleVersion = 1): AuthorityLineageEdge =>
  ({ parentIssuerId: p.id.issuerId, parentKeyVersion: 0, childIssuerId: c.id.issuerId, childKeyVersion: 0, bundleVersion });
const NODES = (): IssuerAuthorityNode[] => [node(ROOT), node(MID), node(SIGNER), node(OTHER)];
const EDGES = (): AuthorityLineageEdge[] => [edge(ROOT, MID), edge(MID, SIGNER), edge(ROOT, OTHER)];
const reg = (nodes: unknown[], edges: AuthorityLineageEdge[] = EDGES(), b: TrustAnchorBundle = bundle()) =>
  buildTrustAnchorRegistry([{ bundle: b, nodes: nodes as IssuerAuthorityNode[], edges, rootIssuerId: "r9-root", rootKeyVersion: 0 }]);
const receipt = issueAttestation({
  issuerId: "r9-signer", keyVersion: 0, secretKey: SIGNER.sk, publicKey: SIGNER.pk, nonce: new Uint8Array(16).fill(0x39), counter: 1n,
  timestamp: "2026-06-01T00:00:00Z", bundleVersion: 1, payload: new Uint8Array([3]), streamId: "r9",
});
const p8 = (r: internal.TrustAnchorRegistry, req: TrustAnchorBundle = bundle()) => runExternalVerificationContract({
  requestVersion: 1, attestationBytes: receipt, signerKeyId: SIGNER.id, trustAnchorBundle: req, trustAnchorVersion: "tav-r9",
  issuerId: "r9-signer", keyVersion: 0, registry: r,
});
const show = (s: VerificationSession): string => `state=${s.state} lineage=${String(s.lineageResolution?.outcome)} basis=${sessionAuthorityBasis(s)} codes=${s.failureCodes.join(",")}`;
const notFinalized = (s: VerificationSession, code: string, what: string): void => {
  assert.notEqual(s.state, "FINALIZED", `${what}: ${show(s)}`);
  assert.ok(s.failureCodes.includes(code), `${what}: expected ${code}; ${show(s)}`);
  assert.notEqual(sessionAuthorityBasis(s), "REGISTRY_BACKED", what);
};
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

test("row 1: the signer's own chain to the root resolves and the registry is otherwise clean: FINALIZED, REGISTRY_BACKED; bytes unchanged", (t) => {
  const r = p8(reg(NODES()));
  assert.equal(r.session.state, "FINALIZED", show(r.session));
  assert.equal(r.session.lineageResolution?.outcome, "RESOLVED");
  assert.equal(sessionAuthorityBasis(r.session), "REGISTRY_BACKED");
  t.diagnostic(`row1 transcriptHash=${r.session.transcriptHash} serializedSha=${sha(r.serializedTranscriptHex)} sessionSha=${sha(JSON.stringify(r.session))}`);
  assert.equal(r.session.transcriptHash, ROW1.transcriptHash, "transcript hash vs unmodified code");
  assert.equal(sha(r.serializedTranscriptHex), ROW1.serializedSha, "serialized transcript vs unmodified code");
  assert.equal(sha(JSON.stringify(r.session)), ROW1.sessionSha, "session vs unmodified code");
});
// Pinned from the run on the unmodified 000f40c core sources (logs\i3-baseline-000f40c.txt line 28, row 1 diagnostic).
const ROW1 = {
  transcriptHash: "d5700e312ade2f8383f30025310ceb1d18d98f23a67f3480226ec1ca1f1318f2",
  serializedSha: "deced34f20eac76d5c7783327b241bbf9475d83cc4313477d0276bf6838275fb",
  sessionSha: "2efa08efb1817274eff2a24719b63a1d8d77d02acd4fcf7ef50932e199551344",
};

test("row 2: an UNRELATED record is REVOKED, malformed, ambiguous or orphaned: FINALIZED (no collateral denial); whole-registry lineage stays FAILED; basis REGISTRY_UNCONFIRMED", () => {
  const cases: Array<[string, unknown[], AuthorityLineageEdge[]]> = [
    ["sibling REVOKED", [node(ROOT), node(MID), node(SIGNER), node(OTHER, "REVOKED")], EDGES()],
    ["sibling malformed", [node(ROOT), node(MID), node(SIGNER), { ...node(OTHER), status: "active" }], EDGES()],
    ["sibling ambiguous", [node(ROOT), node(MID), node(SIGNER), node(OTHER, "ACTIVE", "00".repeat(32)), node(OTHER, "ACTIVE", "11".repeat(32))], EDGES()],
    ["unreachable orphan elsewhere", NODES(), [edge(ROOT, MID), edge(MID, SIGNER)]],
  ];
  for (const [name, nodes, edges] of cases) {
    const s = p8(reg(nodes, edges)).session;
    assert.equal(s.state, "FINALIZED", `${name}: ${show(s)}`);
    assert.equal(s.lineageResolution?.outcome, "FAILED", `${name}: the stored whole-registry record keeps its true outcome`);
    assert.equal(sessionAuthorityBasis(s), "REGISTRY_UNCONFIRMED", name);
  }
});

test("row 2b: an UNRELATED key listed in the registry bundle's revocation set does not deny the signer", () => {
  const s = p8(reg(NODES(), EDGES(), bundle(new Set([str(OTHER)])))).session;
  assert.equal(s.state, "FINALIZED", show(s));
});

test("row 3: a hop ON the signer's chain is missing: NOT finalized, SIGNER_CHAIN_HOP_MISSING", () => {
  notFinalized(p8(reg([node(ROOT), node(SIGNER), node(OTHER)])).session, "SIGNER_CHAIN_HOP_MISSING", "parent record absent");
});

test("row 3: a hop ON the signer's chain is malformed: NOT finalized, SIGNER_CHAIN_HOP_MALFORMED", () => {
  notFinalized(p8(reg([node(ROOT), { ...node(MID), status: "active" }, node(SIGNER), node(OTHER)])).session, "SIGNER_CHAIN_HOP_MALFORMED", "parent malformed");
});

test("row 3: a hop ON the signer's chain is ambiguous (two different records): NOT finalized, SIGNER_CHAIN_HOP_AMBIGUOUS", () => {
  notFinalized(p8(reg([node(ROOT), node(MID, "ACTIVE", "00".repeat(32)), node(MID, "ACTIVE", "22".repeat(32)), node(SIGNER), node(OTHER)])).session,
    "SIGNER_CHAIN_HOP_AMBIGUOUS", "parent ambiguous");
});

test("row 3: a hop ON the signer's chain is REVOKED (record) or revoked by the set; the root itself revoked: NOT finalized, SIGNER_CHAIN_HOP_REVOKED", () => {
  notFinalized(p8(reg([node(ROOT), node(MID, "REVOKED"), node(SIGNER), node(OTHER)])).session, "SIGNER_CHAIN_HOP_REVOKED", "parent REVOKED record");
  notFinalized(p8(reg(NODES(), EDGES(), bundle(new Set([str(MID)])))).session, "SIGNER_CHAIN_HOP_REVOKED", "parent in the registry revocation set");
  notFinalized(p8(reg([node(ROOT, "REVOKED"), node(MID), node(SIGNER), node(OTHER)])).session, "SIGNER_CHAIN_HOP_REVOKED", "root REVOKED");
});

test("row 3: an edge ON the signer's chain from another bundle version: NOT finalized, SIGNER_CHAIN_BUNDLE_VERSION_MISMATCH", () => {
  notFinalized(p8(reg(NODES(), [edge(ROOT, MID), edge(MID, SIGNER, 2), edge(ROOT, OTHER)])).session, "SIGNER_CHAIN_BUNDLE_VERSION_MISMATCH", "edge v2");
});

test("row 4: the signer is not reachable from the root (no edge into it; or only a cycle): NOT finalized, SIGNER_NOT_REACHABLE / SIGNER_CHAIN_CYCLE", () => {
  notFinalized(p8(reg(NODES(), [edge(ROOT, MID), edge(ROOT, OTHER)])).session, "SIGNER_NOT_REACHABLE", "no edge into the signer");
  notFinalized(p8(reg(NODES(), [edge(ROOT, OTHER), edge(MID, SIGNER), edge(SIGNER, MID)])).session, "SIGNER_CHAIN_CYCLE", "signer only in a cycle");
});

// Two layers in P8 (Item 4e, G10-16): the signer's OWN registry state is decided first by registryRevocationState and reported with
// its own revocation-axis code; the signer chain is computed only when that state is NOT_REVOKED. Pinning the first layer's codes
// keeps each layer independently tested (the chain walk alone would also deny these cases, with SIGNER_CHAIN_* codes).
test("layer 1: the signer's own REVOKED registry record is reported as KEY_REVOKED (revocation axis), not only as a chain defect", () => {
  const s = p8(reg([node(ROOT), node(MID), node(SIGNER, "REVOKED"), node(OTHER)])).session;
  assert.notEqual(s.state, "FINALIZED");
  assert.ok(s.failureCodes.includes("KEY_REVOKED"), show(s));
  assert.equal(s.transcript.axes.revocation, false);
});

test("layer 1: the signer listed in the registry bundle's revocation set is reported as KEY_REVOKED (revocation axis)", () => {
  const s = p8(reg(NODES(), EDGES(), bundle(new Set([str(SIGNER)])))).session;
  assert.notEqual(s.state, "FINALIZED");
  assert.ok(s.failureCodes.includes("KEY_REVOKED"), show(s));
});

test("layer 1: the signer with no registry record is reported as AUTHORITY_RECORD_MISSING (revocation axis)", () => {
  const s = p8(reg([node(ROOT), node(MID), node(OTHER)])).session;
  assert.notEqual(s.state, "FINALIZED");
  assert.ok(s.failureCodes.includes("AUTHORITY_RECORD_MISSING"), show(s));
});

test("the signer-chain function itself: resolveSignerLineage RESOLVED with the chain signer -> mid -> root; FAILED with the code on a defect", () => {
  const f = (internal as unknown as Record<string, unknown>)["resolveSignerLineage"] as
    ((r: internal.TrustAnchorRegistry, v: number, k: KeyId) => { outcome: string; chain: string[]; failureCodes: string[] }) | undefined;
  assert.equal(typeof f, "function", "resolveSignerLineage is not exported from internal.ts");
  const ok = f!(reg(NODES()), 1, SIGNER.id);
  assert.deepEqual(ok, { outcome: "RESOLVED", chain: ["r9-signer:0", "r9-mid:0", "r9-root:0"], failureCodes: [] });
  const bad = f!(reg([node(ROOT), node(MID, "REVOKED"), node(SIGNER)]), 1, SIGNER.id);
  assert.equal(bad.outcome, "FAILED");
  assert.deepEqual(bad.failureCodes, ["SIGNER_CHAIN_HOP_REVOKED"]);
  assert.equal(f!(reg(NODES()), 9, SIGNER.id).outcome, "FAILED", "no registry entry for the version: FAILED, no throw");
});
