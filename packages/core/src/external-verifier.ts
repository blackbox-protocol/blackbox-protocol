// SPDX-License-Identifier: Apache-2.0
// External verifier execution contract.
// Topology integration. The request gains an optional `registry` field
// carrying the version-pinned trust-anchor registry; when present, the
// contract runs deterministic authority lineage resolution and binds the
// canonical LineageResolutionRecord into the session via
// buildVerificationSession's optional input.
//
// Composes the primitive runtime + transcript substrate + orchestration
// session + topology resolution into a single deterministic, local,
// pure-function execution pipeline that an external verifier can invoke
// directly.
//
// Strict scope:
// - LOCAL EXECUTION ONLY — no transport, no fetch, no WebSocket, no sockets,
//   no remote calls, no event emission, no async I/O
// - DETERMINISTIC — identical inputs produce byte-identical responses
// - NO RUNTIME NONDETERMINISM — no Date.now, no Math.random,
//   no crypto.randomUUID, no setTimeout, no setInterval, no queueMicrotask
// - NO RUNTIME NEGOTIATION — no fallback bundles, no dynamic discovery,
//   no federation, no multi-root selection.
//
// The contract is the orchestration substrate ONLY. Real transport layers,
// remote-verifier distribution, and live federation are deferred.
//
// requestVersion / responseVersion literals pin the schema; mutation
// requires a new literal value.

import {
  buildVerificationTranscript,
  serializeTranscriptDeterministically,
} from "./transcript-builder.ts";
import {
  buildVerificationSession,
  finalizeVerificationSession,
} from "./orchestration.ts";
import type {
  BuildVerificationSessionInput,
  LineageResolutionRecord,
  VerificationSession,
} from "./orchestration.ts";
import { registryRevocationState, resolveSignerLineage, validateTopology } from "./trust-anchor-registry.ts";
import type { RegistryRevocationState, TrustAnchorRegistry } from "./trust-anchor-registry.ts";
import type { TopologyResolutionResult } from "./topology.ts";
import type { AxisError, KeyId, TrustAnchorBundle, VerificationContext, VerificationResult } from "./types.ts";
import { verifyAttestation } from "./verifier.ts";
import { bindRequestIdentity, copyBytesOnce, snapshotRegistryEntry, snapshotTrustAnchorBundle, snapshotVerificationContext } from "./identity-binding.ts";

/** GREEN-9: the revocation-axis error recorded for each registry state that is not NOT_REVOKED. */
const REGISTRY_STATE_ERROR: Readonly<Record<Exclude<RegistryRevocationState, "NOT_REVOKED">, AxisError>> = Object.freeze({
  REVOKED: { axis: "revocation", code: "KEY_REVOKED", message: "(issuer_id, key_version) revoked by the supplied trust-anchor registry" },
  NO_EVIDENCE: { axis: "revocation", code: "REVOCATION_EVIDENCE_MISSING", message: "the supplied trust-anchor registry's bundle carries no revocation set" },
  NO_RECORD: { axis: "revocation", code: "AUTHORITY_RECORD_MISSING", message: "the supplied trust-anchor registry has no single well-formed authority record for the signer" },
  NO_ENTRY: { axis: "revocation", code: "REGISTRY_ENTRY_MISSING", message: "the supplied trust-anchor registry has no entry for the bundle version" },
});

const HEX_LOOKUP = "0123456789abcdef";

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === undefined) {
      throw new Error("Unexpected undefined byte during hex encoding");
    }
    out += HEX_LOOKUP[(b >> 4) & 0x0f];
    out += HEX_LOOKUP[b & 0x0f];
  }
  return out;
}

export interface ExternalVerificationRequest {
  readonly requestVersion: 1;
  readonly attestationBytes: Uint8Array;
  readonly signerKeyId: KeyId;
  readonly trustAnchorBundle: TrustAnchorBundle;
  readonly verificationContext?: VerificationContext;
  readonly trustAnchorVersion: string;
  readonly issuerId: string;
  readonly keyVersion: number;
  // Optional version-pinned trust-anchor registry. When supplied,
  // the contract runs deterministic authority-lineage resolution against
  // the registry entry matching `trustAnchorBundle.bundleVersion` and binds
  // the resulting LineageResolutionRecord into the session.
  readonly registry?: TrustAnchorRegistry;
}

export interface ExternalVerificationResponse {
  readonly responseVersion: 1;
  readonly session: VerificationSession;
  readonly serializedTranscriptHex: string;
}

function projectLineage(r: TopologyResolutionResult): LineageResolutionRecord {
  return {
    resolutionVersion: 1,
    outcome: r.outcome,
    bundleVersion: r.bundleVersion,
    rootKeyId: r.rootKeyId,
    traversalOrder: [...r.traversalOrder],
    resolvedNodeCount: r.resolvedNodeCount,
    failureCodes: [...r.failureCodes],
  };
}

export function runExternalVerificationContract(
  req: ExternalVerificationRequest,
): ExternalVerificationResponse {
  // GREEN-11 Item 1 (G10-C): every field of the request is read EXACTLY ONCE, here, into local constants; nothing below reads
  // the request object again. A getter, a Proxy or a callback that changes the request during verification therefore cannot
  // make the checked identity differ from the recorded or decided one. Object inputs are copied once (read-once helpers).
  const {
    requestVersion, attestationBytes: callerBytes, signerKeyId: callerKeyId, trustAnchorBundle: callerBundle,
    verificationContext: callerContext, trustAnchorVersion, issuerId, keyVersion, registry: callerRegistry,
  } = req;
  if (requestVersion !== 1) {
    throw new Error(`runExternalVerificationContract: unsupported requestVersion ${String(requestVersion)}`);
  }
  // GREEN-10 (G9-12): the request's issuerId / keyVersion must name exactly the checked key (signerKeyId); otherwise the request
  // is refused here, before any transcript or session exists (IdentityBindingError). The transcript, and so the session and its
  // sessionAuthorityBasis, record the checked key only. GREEN-11: the frozen key id the binder returns is the ONLY key id used.
  const checkedKeyId = bindRequestIdentity(callerKeyId, issuerId, keyVersion);
  const attestationBytes = copyBytesOnce(callerBytes);
  const trustAnchorBundle = snapshotTrustAnchorBundle(callerBundle);
  const bundleVersion = trustAnchorBundle.bundleVersion;
  const verificationContext = snapshotVerificationContext(callerContext);
  // GREEN-12 Item 3 (C11-c): the registry entry for this bundle version is copied ONCE (its bundle, records and revocation set
  // independently owned); the revocation state, the signer lineage and the topology below all read that copy. AWAITING-U2: the
  // registry is still not authenticated.
  const registry = callerRegistry === undefined ? undefined : snapshotRegistryEntry(callerRegistry, bundleVersion);
  const verified = verifyAttestation(
    attestationBytes,
    checkedKeyId,
    trustAnchorBundle,
    verificationContext,
  );
  // GREEN-7/GREEN-9: revocation is a mandatory axis that always overrides. When a registry is supplied, the signer's registry
  // revocation state (registryRevocationState, the one shared decision point) must be NOT_REVOKED; any other state fails the
  // revocation axis and the composite with it, so the session cannot finalize: REVOKED (the registry revokes the key),
  // NO_EVIDENCE (the registry bundle has no revocation set: fail closed, REVOCATION_EVIDENCE_MISSING), NO_RECORD (no single
  // usable authority record for the signer: fail closed, the same rule P7 applies), NO_ENTRY (validateTopology below throws
  // TrustAnchorRegistryError, unchanged). Only the signer's own verdict is affected; other keys keep theirs.
  // Without a registry the session rests on the request bundle alone: see sessionAuthorityBasis (REQUEST_ONLY).
  let result: VerificationResult = verified;
  if (registry !== undefined) {
    const state = registryRevocationState(registry, bundleVersion, checkedKeyId);
    if (state !== "NOT_REVOKED") {
      result = {
        axes: { ...verified.axes, revocation: false },
        composite: false,
        perAxisErrors: [...verified.perAxisErrors, REGISTRY_STATE_ERROR[state]],
      };
    } else {
      // GREEN-10 Item 3 (R9, FAIL-CLOSED APPROVED; representation option (b)): the signer's OWN chain of authority records to
      // the registry root must resolve (resolveSignerLineage, computed here at decision time; no new stored field). A defect on
      // that chain fails the authorization axis with its own code, so the session cannot finalize. A defect elsewhere in the
      // registry does not (no collateral denial); session.lineageResolution below still records the whole-registry outcome, and
      // sessionAuthorityBasis therefore stays REGISTRY_UNCONFIRMED for it.
      const signerLineage = resolveSignerLineage(registry, bundleVersion, checkedKeyId);
      if (signerLineage.outcome !== "RESOLVED") {
        result = {
          axes: { ...verified.axes, authorization: false },
          composite: false,
          perAxisErrors: [
            ...verified.perAxisErrors,
            ...signerLineage.failureCodes.map((code): AxisError => ({
              axis: "authorization", code, message: "the signer's own authority chain in the supplied trust-anchor registry does not resolve",
            })),
          ],
        };
      }
    }
  }
  const transcript = buildVerificationTranscript({
    attestationBytes,
    trustAnchorVersion,
    issuerId: checkedKeyId.issuerId,
    keyVersion: checkedKeyId.keyVersion,
    verificationResult: result,
  });

  // Deterministic topology resolution when registry supplied.
  // The resolver runs over the registry entry matching the request bundle's
  // bundleVersion. Resolution failures surface as session.lineageResolution
  // with outcome="FAILED" + failureCodes; they do NOT short-circuit the
  // session-build path. The transcriptHash is preserved unchanged.
  let sessionInput: BuildVerificationSessionInput;
  if (registry !== undefined) {
    const resolution = validateTopology(registry, bundleVersion);
    sessionInput = { transcript, lineageResolution: projectLineage(resolution) };
  } else {
    sessionInput = { transcript };
  }

  const created = buildVerificationSession(sessionInput);
  const session = finalizeVerificationSession(created);
  const serialized = serializeTranscriptDeterministically(transcript);
  return {
    responseVersion: 1,
    session,
    serializedTranscriptHex: bytesToHex(serialized),
  };
}
