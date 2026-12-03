// SPDX-License-Identifier: Apache-2.0
//
// Static descriptive resources served by the Blackbox MCP server. No file reads, no environment inspection,
// no network. Plain text only.

import { LIMITS } from "../schemas/limits.ts";

export const SERVER_NAME = "blackbox-mcp-server";
export const SERVER_VERSION = "0.1.0";

export const TOOL_NAMES = ["inspect_receipt", "verify_receipt", "check_replay", "check_chain"] as const; // #27: evaluate_gate held back

export const SERVER_METADATA = Object.freeze({
  packageName: "@blackbox/mcp-server",
  packageVersion: SERVER_VERSION,
  private: true,
  transport: "stdio",
  sdk: "@modelcontextprotocol/sdk",
  posture: {
    localOnlyOperation: true,
    noOutboundNetwork: true,
    noTelemetry: true,
    noDynamicCodeExecution: true,
    noHttpListener: true,
    readOnlyTools: true,
    holdsNoKeys: true,
  },
  supportedTools: TOOL_NAMES,
  supportedResources: ["blackbox://metadata", "blackbox://capabilities", "blackbox://trust-boundary", "blackbox://limitations"],
  externalReview: "none",
  note: "No compliance or certification claim is made by this package.",
});

export const CAPABILITIES_TEXT = `# Blackbox MCP server: capabilities

Tools (all read-only, local, no network, no keys):

- inspect_receipt: parse a COSE_Sign1 receipt and return its protected headers and sizes.
- verify_receipt: run the seven-axis verifier on one receipt against a caller-supplied trust-anchor bundle. The replay axis reports not_evaluated (no tracker is kept).
- check_replay: normalize a replay scope and check the shape of a nonce and counter. It never records anything.
- check_chain: sequence-mode chain verification over up to ${String(LIMITS.MAX_CHAIN_LENGTH)} receipts.

Coming, not in this release: evaluate_gate. It is held back until a signed trusted list exists, and it is not shipped as a preview.

Resources: blackbox://metadata, blackbox://capabilities, blackbox://trust-boundary, blackbox://limitations.
`;

export const TRUST_BOUNDARY_TEXT = `# Blackbox MCP server: trust boundary

- The client supplies receipts, public keys and policies. The server holds no private key, reads no file and opens no network connection.
- Every input is validated twice: by the tool's JSON Schema (unknown keys are refused) and by the handler's own limits.
- Output is passed through a redactor that replaces fields named like secrets and never echoes byte fields in full.
- State-changing replay tracking is not exposed. A host that needs it uses @blackbox/core directly.
- A passing verify_receipt result says the receipt checks out against the bundle the client supplied. It does not say the bundle is the right one.
`;

export const LIMITATIONS_TEXT = `# Blackbox MCP server: limitations

- Pre-release, private package. No external review has been done.
- stdio transport only; one process per client.
- Input limits: receipts up to 16 KiB decoded, chains up to 256 receipts, strings up to 8 KiB, objects up to 32 keys.
- Verification is only as good as the trust-anchor bundle the client passes in.
- The replay and chain axes need context a single call does not have; replay is reported as not_evaluated.
`;
