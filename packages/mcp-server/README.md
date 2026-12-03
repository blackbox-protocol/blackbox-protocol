<!-- SPDX-License-Identifier: Apache-2.0 -->
# @blackbox/mcp-server (PREVIEW package, private, pre-release)

This package is part of Black Box Protocol v1.0: documented and tested, but its tool names, resource names and reply shapes are not a stability promise in this release (see API-STABILITY.md).

A local Model Context Protocol server for Blackbox receipts, built on the official MCP TypeScript SDK
(`@modelcontextprotocol/sdk`, pinned to an exact version in `package.json`). It runs over stdio, holds no key,
reads no file and opens no network connection.

## Tools (all read-only)

| Tool | What it does |
|---|---|
| `inspect_receipt` | Parse a COSE_Sign1 receipt; return protected headers and sizes. No signature check. |
| `verify_receipt` | Seven-axis verification of one receipt against a bundle the client supplies. Replay is `not_evaluated`. |
| `check_replay` | Normalize a replay scope and check the shape of a nonce and counter. Records nothing. |
| `check_chain` | Sequence-mode chain verification over up to 256 receipts. |

**Coming, not in this release:** `evaluate_gate`. It is held back until a signed trusted list exists, and it is not shipped as a preview.

Resources: `blackbox://metadata`, `blackbox://capabilities`, `blackbox://trust-boundary`, `blackbox://limitations`.

A failed verification is a normal tool result with `composite: false`. A malformed or oversized request is refused
at the schema layer (unknown keys are refused) or by the handler's own limits.

## Run

Needs Node 22.18 or newer (the sources are TypeScript run directly) and the workspace install.

```
node packages/mcp-server/bin/blackbox-mcp-server.mjs
```

Client configuration example (stdio):

```json
{ "mcpServers": { "blackbox": { "command": "node", "args": ["<repo>/packages/mcp-server/bin/blackbox-mcp-server.mjs"] } } }
```

## Tests

`pnpm --filter @blackbox/mcp-server test` runs the tool tests, the package-metadata tests, and `tests/mcp-client.test.ts`,
which starts the server as a child process and drives it with the SDK's own `Client` and `StdioClientTransport`.

## Limits

Pre-release. No external review. Verification is only as good as the trust-anchor bundle the client passes in.
