// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. Types of scripts/python-pin.mjs (freeze-6 candidate: the documented type check covers packages/repro).
export declare const PIN_PATH_SUFFIX: string;
export interface ReceiptPin { sha256: string; byteLength: number; path: string }
export declare function receiptPin(resultsDir?: string): ReceiptPin;
export declare function pinnedVersions(lockPath?: string): Record<string, string>;
export interface HashedLockEntry { name: string; version: string; hashes: string[] }
export declare function hashedLockEntries(lockPath?: string): HashedLockEntry[];
export declare function compareVersions(installed: Record<string, string | undefined>, pins?: Record<string, string>): string[];
export declare function findVerifierPy(venv: string): string | null;
export interface PythonPinCheck { ok: boolean; pin: string; found: string | null; sha256: string | null; reason: string | null }
export declare function checkPythonPin(venv: string, resultsDir?: string): PythonPinCheck;
