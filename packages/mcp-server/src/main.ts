// SPDX-License-Identifier: Apache-2.0
//
// stdio entry for the Blackbox MCP server. The SDK's StdioServerTransport reads newline-delimited JSON-RPC from
// stdin and writes to stdout; nothing else is ever written to stdout.

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createBlackboxMcpServer } from "./server.ts";

export async function runStdioServer(): Promise<void> {
  const server = createBlackboxMcpServer();
  await server.connect(new StdioServerTransport());
}
