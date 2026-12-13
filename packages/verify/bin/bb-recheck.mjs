#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. The bb-recheck command (G14, v1.0.1): re-checks every published receipt. The package ships TypeScript
// sources, so this launcher registers the tsx loader (a runtime dependency of @blackbox/verify) and runs src/recheck.ts main().
// usage: bb-recheck [<run or results dir> ...] [--chain] [--components <dir>] [--corpora <dir>] [--trust <dir>]
import { register } from "tsx/esm/api";

register();
const { main } = await import("../src/recheck.ts");
process.exit(main(process.argv.slice(2)));
