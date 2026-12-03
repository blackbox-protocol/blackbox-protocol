// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol.
// GJF-13 child: open the journal in argv[2], keep it (never closed), print OPENED or REFUSED:<reason>.
import { createFileGateJournal } from "../../src/gate-journal-file.ts";

const dir = process.argv[2] as string;
try {
  createFileGateJournal(dir, { skipReceiptVerification: true, allowUnprovenWindowsDurability: true }); // never closed: the lock outlives this process, so a later opener is refused too (no automatic reclaim)
  process.stdout.write("OPENED\n");
} catch (e) {
  process.stdout.write(`REFUSED:${e instanceof Error ? e.message : String(e)}\n`);
}
