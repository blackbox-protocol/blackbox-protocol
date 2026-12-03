// SPDX-License-Identifier: Apache-2.0
//
// @blackbox/core public API manifest — generator + drift gate.
//
//   node scripts/api-manifest.mjs generate   # (re)write api/core-api.json
//   node scripts/api-manifest.mjs check       # fail on drift (CI gate)
//
// The manifest is derived from the PACKED artifact surface (the built
// `dist/*.js` runtime exports + the emitted `dist/*.d.ts` declaration exports),
// NOT from `src/index.ts`. The classification (stable / experimental / internal)
// is the Chair-approved Phase 1 decision, encoded below. The gate enforces:
//
//   1. every externally reachable runtime export is classified (no new export
//      without a manifest update);
//   2. no stable export disappears; no classification changes unexpectedly;
//   3. no undeclared package subpath leaks a new reachable path;
//   4. the transitive DECLARATION closure of every public export stays within
//      its allowed stability band (a stable declaration may not depend on an
//      experimental / internal / removed / unclassified type; an experimental
//      declaration may not depend on internal / removed / unclassified);
//   5. every immutable protocol-constant wire VALUE is unchanged (distinct from
//      the experimental status of the constant's TypeScript symbol/path);
//   6. the regenerated manifest is byte-identical to the committed one
//      (deterministic ordering, no timestamps, no machine paths).
//
// No new dependency is introduced: this uses the TypeScript compiler API, which
// is already a workspace devDependency.

import ts from "typescript";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { join } from "node:path";

const CORE_DIR = fileURLToPath(new URL("..", import.meta.url));
const DIST_DIR = join(CORE_DIR, "dist");
const MANIFEST_PATH = join(CORE_DIR, "api", "core-api.json");

// Supported package subpaths → (declaration entry, runtime entry).
const SUBPATHS = {
  ".": { dts: "index.d.ts", js: "index.js" },
  "./replay-tracker-file": { dts: "replay-tracker-file.d.ts", js: "replay-tracker-file.js" },
  // Staging, 28 Nov 2026: subpaths the package already exported but this list did not declare (check 3b).
  "./es256-node": { dts: "es256-node.d.ts", js: "es256-node.js" },
  "./experimental": { dts: "experimental.d.ts", js: "experimental.js" },
  "./ml-dsa": { dts: "ml-dsa.d.ts", js: "ml-dsa.js" },
  // BRANCH C step 4 (29 Nov 2026): the durable gate chain journal (file system; one writer).
  "./gate-journal-file": { dts: "gate-journal-file.d.ts", js: "gate-journal-file.js" },
};

// ---------------------------------------------------------------------------
// Chair-approved Phase 1 classification (by exported symbol name).
// ---------------------------------------------------------------------------

const STABLE = new Set([
  // verification
  "verifyAttestation", "parseEnvelope", "composeVerdict",
  "verifyAttestationSequence", "verifyMultiSignerReceipt", "createInMemoryReplayTracker",
  "serializeReplayScope", "serializeKeyId", "receiptContentHash",
  // issuance
  "issueAttestation", "issueMultiSignerAttestation", "cosignAttestation",
  "issueAttestationWithSecretKeyCleanup", "issueMultiSignerAttestationWithSecretKeyCleanup",
  "cosignAttestationWithSecretKeyCleanup", "IssuanceError",
  // Staging, 28 Nov 2026 (operator with Blackbox 45): promoted from experimental because the shipped CLI and gate depend on
  // them. ES256 / ESP256 issuance is offered to library users as the CLI offers it (`sign --alg`); stated in CHANGELOG.md.
  "issueEs256Attestation", "Es256IssuanceInput", "issueMixedMultiSignerAttestation", "cosignMixedAttestation",
  "MixedMultiSignerIssuanceInput", "SignerKeyInput", "Ed25519SignerInput", "P256SignerInput",
  // ./es256-node (node-only P-256 key helpers the CLI uses for `sign --alg ES256`):
  "Es256KeyPair", "es256KeyPairFromPrivateScalar", "es256GenerateKeyPair",
  "ES256_ALG", "ESP256_ALG", "p256Verify", "p256IsValidPublicKey", "parseCoseSign",
  // key / bundle version range validation (Blackbox 45: a genuine validation utility, no capability handed out):
  "VERSION_MAX", "isVersionInRange", "versionRangeProblem",
  // crypto + CBOR reference toolkit
  "ed25519Sign", "ed25519Verify", "ed25519PublicKey", "sha256",
  "cborEncodeDeterministic", "cborDecode", "zeroizeSecretKey", "CborDeterministicError",
  // single-signer COSE reference toolkit (stability established by Phase 1)
  "buildCoseSign1", "parseCoseSign1", "buildSigStructure",
  "buildProtectedHeadersBytes", "parseProtectedHeaders",
  "CoseSign1ParseError", "CoseSignParseError", "EDDSA_ALG",
  // stable public types
  "AxisVerdicts", "VerificationResult", "AxisError", "KeyId", "TrustAnchorBundle",
  "VerificationContext", "IssuanceInput", "AttestationEnvelope", "ReplayScope",
  "ReplayRejectionCode", "ReplayVerificationMode", "ReplayTracker",
  "ChainVerificationMode", "ChainRejectionCode", "CosignerInput",
  "MultiSignerIssuanceInput", "PerSignerVerdict", "MultiSignerVerificationResult",
  "CborKey", "CborValue", "CoseSignatureBlock", "MultiSignerAttestationEnvelope",
  "ProtectedHeaders", "SignerProtectedHeaders", "ChainCommitmentOverrides",
  "SequenceVerificationOptions", "SequenceVerificationResult",
  // replay-tracker-file subpath
  "createFileBackedReplayTracker", "FileBackedReplayTrackerError",
  "FileBackedReplayTrackerOptions",
]);

const EXPERIMENTAL = new Set([
  // format-critical multi-signer / low-level helpers (wire format stable; exact
  // TS helper API may evolve before 1.0)
  "buildMultiSignerSigStructure", "buildSignerProtectedHeadersBytes",
  "parseSignerProtectedHeaders", "buildCoseSign",
  "SIG_STRUCTURE_CONTEXT_MULTI", "LABEL_PREV_HASH", "LABEL_RECEIPT_KIND", "LABEL_STREAM_ID",
  "receiptEnvelopeHash",
  // usable replay-adjudication subset
  "REPLAY_ADJUDICATION_STATES", "REPLAY_FAILURE_CODES",
  "buildReplayAdjudicationEnvelope", "buildReplayKey",
  "AdjudicationTranscript", "OperationalReplayVerdict", "ReplayAdjudicationEnvelope",
  "ReplayClassification", "ReplayFailureCode",
  "ReplayAdjudicationResult", "ReplayAdjudicationState",
  // Staging, 28 Nov 2026 (operator with Blackbox 45, under the owner's delegation): exports added after the 4bf5cd8
  // manifest, classified EXPERIMENTAL (the narrowest public band) until a stability review promotes them.
  // (the ES256 / P-256 and mixed multi-signer exports first listed here were promoted to STABLE; see the STABLE list)
  // replay-attempt capture (core entry and the file-backed tracker subpath):
  "capturedReplayAttempt", "capturedFileBackedReplayAttempt", "RecordReplayAttempt",
  // ./experimental (documented as an experimental subpath in CHANGELOG.md): registry, topology, verification sessions.
  "EXPERIMENTAL_API_VERSION", "VERIFICATION_SESSION_STATES", "buildVerificationSession", "finalizeVerificationSession",
  "VerificationSession", "VerificationSessionState", "VerificationSessionTranscript", "BuildVerificationSessionInput",
  "LineageResolutionRecord", "VerificationTranscript", "TOPOLOGY_FAILURE_CODES", "TOPOLOGY_MODULE_VERSION",
  "assertResolvedTopology", "resolveAuthorityLineage", "sortAuthorityNodes", "sortLineageEdges", "topologyKeyId",
  "AuthorityLineageEdge", "IssuerAuthorityNode", "LineageResolutionFailure", "ResolveAuthorityLineageInput",
  "TopologyFailureCode", "TopologyResolutionResult", "TrustAnchorRegistryError", "buildTrustAnchorRegistry", "isAuthorityValid",
  "listBundleVersions", "lookupBundle", "resolveAuthority", "validateTopology", "RegistryEntry", "TrustAnchorRegistry",
  // ./ml-dsa: post-quantum receipts are conditional (Blackbox 45), so EXPERIMENTAL. Declared exception to the "no shipped
  // dependent" rule: the gate imports the ML_DSA_* identifiers and the MlDsaVerifier / MlDsaVerificationContext types from
  // here. MlDsaVerificationContext carries the mlDsaVerifier field that left the STABLE VerificationContext (type only).
  "ML_DSA_44_ALG", "ML_DSA_65_ALG", "ML_DSA_87_ALG", "ML_DSA_ALGS", "ML_DSA_SIZES", "isMlDsaAlg",
  "MlDsaIssuanceInput", "MlDsaVerifier", "MlDsaVerificationContext", "issueMlDsaAttestation",
  // ./gate-journal-file (BRANCH C step 4): the durable gate chain journal; new, so EXPERIMENTAL. No shipped package imports it
  // (a deployer installs it in the gate's eighth setup slot).
  "createFileGateJournal", "FileGateJournal", "FileGateJournalOptions", "FileJournalHead", "FileJournalIntentClaim", "FileJournalCommit",
  "GateJournalFileError",
]);

// Not part of the supported public API. Must never be a runtime export of, or a
// declaration export from, a supported entrypoint.
const INTERNAL = new Set([
  "_INTERNALS",
  // per-axis verifier evaluators — implementation decomposition
  "evaluateCryptographicAxis",
  "evaluateSemanticAxis",
  "evaluateAuthorizationAxis",
  "evaluateTemporalAxis",
  "evaluateRevocationAxis",
  // file-backed-tracker test-injection seam type
  "FsLike",
]);

// Symbols intentionally REMOVED from the public surface.
const REMOVE = new Set([
  "adjudicateReplayAttempt",
  "assertReplayDeterminism",
  "resolveReplayAuthority",
  "AdjudicateReplayAttemptInput",
]);

// Compatibility roles (Axis B), where useful. Default [] otherwise.
const ROLES = {
  ed25519Sign: ["format-critical", "reference-implementation"],
  ed25519Verify: ["format-critical", "reference-implementation"],
  ed25519PublicKey: ["format-critical", "reference-implementation"],
  sha256: ["format-critical", "reference-implementation"],
  cborEncodeDeterministic: ["format-critical", "reference-implementation"],
  cborDecode: ["format-critical", "reference-implementation"],
  buildCoseSign1: ["format-critical", "reference-implementation"],
  parseCoseSign1: ["format-critical", "reference-implementation"],
  buildSigStructure: ["format-critical", "reference-implementation"],
  buildProtectedHeadersBytes: ["format-critical", "reference-implementation"],
  parseProtectedHeaders: ["format-critical", "reference-implementation"],
  receiptContentHash: ["format-critical", "operational", "reference-implementation"],
  receiptEnvelopeHash: ["operational"],
  EDDSA_ALG: ["format-critical"],
  SIG_STRUCTURE_CONTEXT_MULTI: ["format-critical"],
  LABEL_PREV_HASH: ["format-critical"],
  LABEL_RECEIPT_KIND: ["format-critical"],
  LABEL_STREAM_ID: ["format-critical"],
  buildMultiSignerSigStructure: ["format-critical"],
  buildSignerProtectedHeadersBytes: ["format-critical"],
  parseSignerProtectedHeaders: ["format-critical"],
  buildCoseSign: ["format-critical"],
  parseCoseSign: ["format-critical"],
  verifyAttestation: ["high-level-product"],
  verifyMultiSignerReceipt: ["high-level-product"],
  issueAttestation: ["high-level-product"],
  issueMultiSignerAttestation: ["high-level-product"],
  cosignAttestation: ["high-level-product"],
  createInMemoryReplayTracker: ["operational"],
  createFileBackedReplayTracker: ["operational"],
};

// Immutable protocol wire VALUES. The exported symbol's stability is tracked
// above; the value here is an immutable protocol commitment regardless of the
// symbol's experimental status.
const PROTOCOL_CONSTANTS = {
  EDDSA_ALG: -8,
  SIG_STRUCTURE_CONTEXT_MULTI: "Signature",
  LABEL_PREV_HASH: "prev_hash",
  LABEL_RECEIPT_KIND: "receipt_kind",
  LABEL_STREAM_ID: "stream_id",
};

function stabilityOf(name) {
  if (STABLE.has(name)) return "stable";
  if (EXPERIMENTAL.has(name)) return "experimental";
  if (INTERNAL.has(name)) return "internal";
  if (REMOVE.has(name)) return "remove";
  return null;
}

// ---------------------------------------------------------------------------
// Surface derivation
// ---------------------------------------------------------------------------

async function runtimeExportNames(jsFile) {
  const mod = await import(pathToFileURL(join(DIST_DIR, jsFile)).href);
  return new Set(Object.keys(mod).filter((k) => k !== "default"));
}

function makeProgram() {
  const entries = Object.values(SUBPATHS).map((s) => join(DIST_DIR, s.dts));
  const program = ts.createProgram(entries, {
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    target: ts.ScriptTarget.ES2022,
    declaration: true,
    skipLibCheck: true,
    strict: true,
    noEmit: true,
  });
  return { program, checker: program.getTypeChecker() };
}

function moduleExportSymbols(program, checker, dtsFile) {
  const sf = program.getSourceFile(join(DIST_DIR, dtsFile));
  if (!sf) throw new Error(`missing declaration entry: ${dtsFile}`);
  const moduleSym = checker.getSymbolAtLocation(sf);
  if (!moduleSym) throw new Error(`no module symbol for ${dtsFile}`);
  return checker.getExportsOfModule(moduleSym);
}

function resolveAlias(checker, sym) {
  return sym.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(sym) : sym;
}

async function deriveSurface() {
  const { program, checker } = makeProgram();
  const surface = {};
  const runtimeBySubpath = {};
  for (const [subpath, { dts, js }] of Object.entries(SUBPATHS)) {
    const runtimeNames = await runtimeExportNames(js);
    runtimeBySubpath[subpath] = runtimeNames;
    const exportSyms = moduleExportSymbols(program, checker, dts);
    const list = [];
    for (const sym of exportSyms) {
      const name = sym.name;
      const kind = runtimeNames.has(name) ? "runtime" : "type";
      list.push({ name, kind });
    }
    // Any runtime export the type surface does not enumerate (defensive).
    for (const name of runtimeNames) {
      if (!list.some((e) => e.name === name)) list.push({ name, kind: "runtime" });
    }
    list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    surface[subpath] = list;
  }
  return { program, checker, surface, runtimeBySubpath };
}

// ---------------------------------------------------------------------------
// Manifest construction (deterministic)
// ---------------------------------------------------------------------------

function buildManifest(surface) {
  const exportsBySubpath = {};
  const unclassified = [];
  for (const [subpath, list] of Object.entries(surface)) {
    exportsBySubpath[subpath] = list.map((e) => {
      const stability = stabilityOf(e.name);
      if (!stability) unclassified.push(`${subpath}:${e.name}`);
      const entry = { name: e.name, kind: e.kind, stability: stability ?? "UNCLASSIFIED" };
      const roles = ROLES[e.name];
      if (roles) entry.roles = roles;
      if (Object.prototype.hasOwnProperty.call(PROTOCOL_CONSTANTS, e.name)) {
        entry.wireValue = PROTOCOL_CONSTANTS[e.name];
        entry.wireValueImmutable = true;
      }
      return entry;
    });
  }
  const manifest = {
    schemaVersion: 1,
    package: "@blackbox/core",
    runtimeContract: "node>=20",
    moduleFormat: "esm",
    subpaths: Object.fromEntries(
      Object.entries(SUBPATHS).map(([k, v]) => [k, { types: `./dist/${v.dts}`, default: `./dist/${v.js}` }]),
    ),
    exports: exportsBySubpath,
    protocolConstants: Object.fromEntries(
      Object.keys(PROTOCOL_CONSTANTS).sort().map((k) => [
        k,
        { symbolStability: stabilityOf(k), wireValue: PROTOCOL_CONSTANTS[k], wireValueImmutable: true },
      ]),
    ),
    cli: { bin: "blackbox", subcommands: ["cosign", "inspect", "sign", "verify"] },
  };
  return { manifest, unclassified };
}

function serialize(manifest) {
  return JSON.stringify(manifest, null, 2) + "\n";
}

// ---------------------------------------------------------------------------
// Transitive declaration-closure enforcement
// ---------------------------------------------------------------------------

const RANK = { stable: 0, experimental: 1, internal: 2 };

function collectReferencedTypeSymbols(checker, node, acc) {
  const visit = (n) => {
    if (ts.isTypeReferenceNode(n)) {
      const id = rightmostIdentifier(n.typeName);
      if (id) addSymbol(checker, id, acc);
    } else if (ts.isImportTypeNode(n) && n.qualifier) {
      const id = rightmostIdentifier(n.qualifier);
      if (id) addSymbol(checker, id, acc);
    } else if (ts.isExpressionWithTypeArguments(n) && ts.isIdentifier(n.expression)) {
      addSymbol(checker, n.expression, acc);
    }
    ts.forEachChild(n, visit);
  };
  visit(node);
}

function rightmostIdentifier(entity) {
  if (ts.isIdentifier(entity)) return entity;
  if (ts.isQualifiedName(entity)) return entity.right;
  return null;
}

function addSymbol(checker, idNode, acc) {
  let sym = checker.getSymbolAtLocation(idNode);
  if (!sym) return;
  if (sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
  if (sym.flags & ts.SymbolFlags.TypeParameter) return;
  acc.add(sym);
}

function classifyReferencedSymbol(sym, publicBySymbol) {
  if (publicBySymbol.has(sym)) return { band: publicBySymbol.get(sym), external: false, name: sym.name };
  const decls = sym.getDeclarations() ?? [];
  if (decls.length === 0) return { band: "external", external: true, name: sym.name };
  const file = decls[0].getSourceFile().fileName.replace(/\\/g, "/");
  const inPackage = file.includes("/packages/core/");
  const inNodeModulesOrLib = file.includes("/node_modules/") || decls[0].getSourceFile().isDeclarationFile && !inPackage;
  if (inPackage) return { band: "internal-undeclared", external: false, name: sym.name, file };
  if (inNodeModulesOrLib) return { band: "external", external: true, name: sym.name };
  return { band: "external", external: true, name: sym.name };
}

function analyzeClosure(program, checker) {
  // Global public-symbol → stability map (resolved-symbol identity), across all
  // subpaths, so a reference from one subpath to a public type declared for the
  // other subpath (e.g. ReplayTracker) is recognized as public.
  const publicBySymbol = new Map();
  const publicSyms = [];
  for (const { dts } of Object.values(SUBPATHS)) {
    for (const sym of moduleExportSymbols(program, checker, dts)) {
      const stability = stabilityOf(sym.name);
      const resolved = resolveAlias(checker, sym);
      if (stability && stability !== "internal") {
        publicBySymbol.set(resolved, stability);
        publicSyms.push({ name: sym.name, stability, resolved });
      }
    }
  }
  const violations = [];
  for (const { name, stability, resolved } of publicSyms) {
    const refs = new Set();
    for (const decl of resolved.getDeclarations() ?? []) {
      collectReferencedTypeSymbols(checker, decl, refs);
    }
    for (const refSym of refs) {
      if (refSym === resolved) continue;
      const c = classifyReferencedSymbol(refSym, publicBySymbol);
      if (c.external) continue;
      if (c.band === "internal-undeclared") {
        violations.push(`${stability} export "${name}" transitively requires package-internal type "${c.name}" (not part of the public API)`);
        continue;
      }
      // c.band is a public stability band.
      if (RANK[c.band] > RANK[stability]) {
        violations.push(`${stability} export "${name}" transitively requires ${c.band} type "${c.name}"`);
      }
    }
  }
  return violations;
}

// ---------------------------------------------------------------------------
// Protocol-constant wire-value enforcement
// ---------------------------------------------------------------------------

async function checkProtocolValues() {
  const mod = await import(pathToFileURL(join(DIST_DIR, "index.js")).href);
  const problems = [];
  for (const [name, expected] of Object.entries(PROTOCOL_CONSTANTS)) {
    if (!(name in mod)) { problems.push(`protocol constant ${name} missing from runtime surface`); continue; }
    if (mod[name] !== expected) {
      problems.push(`IMMUTABLE protocol value drift: ${name} = ${JSON.stringify(mod[name])} (expected ${JSON.stringify(expected)})`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Modes
// ---------------------------------------------------------------------------

async function generate() {
  const { surface } = await deriveSurface();
  const { manifest, unclassified } = buildManifest(surface);
  if (unclassified.length) {
    console.error("UNCLASSIFIED reachable exports (add to classification before generating):");
    for (const u of unclassified) console.error(`  - ${u}`);
    process.exit(1);
  }
  writeFileSync(MANIFEST_PATH, serialize(manifest));
  console.log(`wrote ${MANIFEST_PATH}`);
}

async function check() {
  const failures = [];
  const { program, checker, surface, runtimeBySubpath } = await deriveSurface();
  const { manifest, unclassified } = buildManifest(surface);
  for (const u of unclassified) failures.push(`unclassified reachable export: ${u}`);

  // (1) regenerated manifest must byte-match the committed one.
  let committed = null;
  try { committed = readFileSync(MANIFEST_PATH, "utf8"); } catch { failures.push("committed manifest missing (run: generate)"); }
  const regenerated = serialize(manifest);
  if (committed !== null && committed !== regenerated) {
    failures.push("manifest drift: regenerated surface differs from committed api/core-api.json (a reachable export was added/removed/reclassified, or a subpath changed)");
  }

  // (3b) staging, 28 Nov 2026: every subpath the package actually EXPORTS (package.json "exports") must be a supported subpath
  // here. Before, check (3) compared only with this file's own SUBPATHS list, so an exported subpath missing from it was never
  // analysed (that is how "./ml-dsa" exported a stream-less issuance path unseen; fixed in 1900071).
  const pkgExports = JSON.parse(readFileSync(join(CORE_DIR, "package.json"), "utf8")).exports ?? {};
  for (const sub of Object.keys(pkgExports).sort()) {
    if (!(sub in SUBPATHS)) failures.push(`undeclared package subpath: "${sub}" is in package.json exports but not classified in SUBPATHS (its exports are unchecked)`);
  }

  // (4) transitive closure bands.
  for (const v of analyzeClosure(program, checker)) failures.push(`closure violation: ${v}`);

  // (5) immutable protocol wire values.
  for (const p of await checkProtocolValues()) failures.push(p);

  // (6) RUNTIME reachability — inspect the actual emitted JS export namespace of
  // every supported entrypoint (Object.keys of the imported module). No INTERNAL,
  // REMOVE, or unclassified symbol may be runtime-reachable. This catches an
  // emitted JavaScript export that has NO declaration — the exact defect that
  // declaration-only analysis (e.g. under stripInternal) cannot see.
  for (const [subpath, runtimeNames] of Object.entries(runtimeBySubpath)) {
    for (const name of [...runtimeNames].sort()) {
      const st = stabilityOf(name);
      if (st === "internal" || st === "remove") {
        failures.push(`runtime-reachability violation: ${st.toUpperCase()} symbol "${name}" is a runtime export of supported entrypoint "${subpath}"`);
      } else if (st === null) {
        failures.push(`runtime-reachability violation: unclassified runtime export "${name}" at supported entrypoint "${subpath}"`);
      }
    }
  }

  if (failures.length) {
    console.error("API DRIFT GATE: FAIL");
    for (const f of failures) console.error(`  ✗ ${f}`);
    process.exit(1);
  }
  console.log("API DRIFT GATE: PASS (surface, closure, and protocol values match the committed manifest)");
}

async function enumerate() {
  const { surface, runtimeBySubpath } = await deriveSurface();
  for (const [subpath, list] of Object.entries(surface)) {
    console.log(`\nentrypoint "${subpath}":`);
    const counts = { stable: 0, experimental: 0, internal: 0, remove: 0, UNCLASSIFIED: 0 };
    for (const e of list) {
      const st = stabilityOf(e.name) ?? "UNCLASSIFIED";
      counts[st] += 1;
      console.log(`  ${e.kind.padEnd(7)} ${e.name} : ${st}`);
    }
    const rt = [...(runtimeBySubpath[subpath] ?? [])].sort();
    console.log(`  runtime export namespace (${rt.length}): ${rt.join(", ") || "(none)"}`);
    console.log(`  counts: stable=${counts.stable} experimental=${counts.experimental} internal=${counts.internal} remove=${counts.remove} unclassified=${counts.UNCLASSIFIED}`);
  }
}

const mode = process.argv[2];
if (mode === "generate") await generate();
else if (mode === "check") await check();
else if (mode === "enumerate") await enumerate();
else { console.error("usage: api-manifest.mjs <generate|check|enumerate>"); process.exit(2); }
