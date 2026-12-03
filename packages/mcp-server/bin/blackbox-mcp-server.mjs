#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
//
// Bin entry for @blackbox/mcp-server. stdio only; no command-line arguments are accepted.
// Needs Node 22.18 or newer (it runs the TypeScript sources directly).

import { runStdioServer } from "../src/main.ts";

if (process.argv.length > 2) {
  process.stderr.write("blackbox-mcp-server: stdio mode only; no command-line arguments are accepted.\n");
  process.exit(2);
}

runStdioServer().catch((err) => {
  process.stderr.write(`blackbox-mcp-server: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
