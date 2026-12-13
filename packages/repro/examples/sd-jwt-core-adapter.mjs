// SPDX-License-Identifier: Apache-2.0
// Copyright Black Box Protocol. EXAMPLE adapter for adapter contract 1 (docs/ADAPTER-CONTRACT.md), written the way a vendor would:
// rejectionRule "origin-field", faultMode A9. It drives @sd-jwt/core 0.19.0 from the kit's reference install (npm run kit:install).
// Copy it, replace the library call with your own verifier's, and keep the output rules: ONE JSON line on stdout, exit 0.
// usage (by the runner): node sd-jwt-core-adapter.mjs <corpusDir> <corpusId> <caseId> <inputRel>
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const req = createRequire(join(here, "../configs/sd-jwt-js/js/package.json")); // the kit's installed copy of the library
const { SDJwtInstance } = await import(pathToFileURL(req.resolve("@sd-jwt/core")).href);
const { SDJWTException } = await import(pathToFileURL(req.resolve("@sd-jwt/utils")).href);
const { digest } = await import(pathToFileURL(req.resolve("@sd-jwt/crypto-nodejs")).href);

const [corpusDir, corpusId, caseId, inputRel] = process.argv.slice(2);
const out = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const base = { schema: "bb-eu-adapter-result-2", adapterId: "example-sd-jwt-core", library: { name: "@sd-jwt/core", version: "0.19.0" }, corpusId, caseId };
let bytes;
try { bytes = readFileSync(join(corpusDir, inputRel)); } catch (e) {
  // the adapter itself failed: say so (origin "adapter"); the runner grades this ERROR, never REJECT
  out({ ...base, inputSha256: "", verdict: "REJECT", rejection: { errorClass: "AdapterInputError", origin: "adapter", message: String(e?.message ?? e).slice(0, 200) }, callbackFaults: [], configuration: { passed: null } });
  process.exit(0);
}
const inputSha256 = createHash("sha256").update(bytes).digest("hex");
const token = bytes.toString("utf8").trim();
const ctx = JSON.parse(readFileSync(join(corpusDir, "context.json"), "utf8"));
const keys = JSON.parse(readFileSync(join(corpusDir, "keys.public.json"), "utf8"));

// Key callbacks never throw; every false they return is labelled (contract section 2, callbackFaults; faultMode A9 codes).
const callbackFaults = [];
const edVerifier = (jwk, role) => async (data, sig) => {
  if (jwk === undefined) { callbackFaults.push({ role, reason: "KEY_ABSENT" }); return false; }
  if (jwk === null || typeof jwk !== "object" || Array.isArray(jwk)) { callbackFaults.push({ role, reason: "CNF_MALFORMED" }); return false; }
  let key; try { key = createPublicKey({ key: jwk, format: "jwk" }); } catch { callbackFaults.push({ role, reason: "KEY_LOAD_FAILED" }); return false; }
  if (key.asymmetricKeyType !== "ed25519") { callbackFaults.push({ role, reason: "KEY_TYPE_OUTSIDE_PROFILE" }); return false; }
  try { return edVerify(null, Buffer.from(data), key, Buffer.from(sig, "base64url")); } catch { callbackFaults.push({ role, reason: "VERIFY_CALL_THREW" }); return false; }
};
const holderVerifier = async (data, sig, payload) => {
  const cnf = payload?.cnf;
  if (cnf !== undefined && cnf !== null && typeof cnf === "object" && !Array.isArray(cnf) && cnf.jwk === undefined) {
    callbackFaults.push({ role: "holder", reason: "KEY_TYPE_OUTSIDE_PROFILE" }); // another key representation (kid, jkt, ...): outside this configuration
    return false;
  }
  const jwk = cnf === undefined ? undefined : (cnf === null || typeof cnf !== "object" || Array.isArray(cnf)) ? null : cnf.jwk;
  return edVerifier(jwk, "holder")(data, sig);
};
const sdjwt = new SDJwtInstance({ hasher: digest, hashAlg: "sha-256", verifier: edVerifier(keys.issuer, "issuer"), kbVerifier: holderVerifier });
const verifyOptions = { keyBindingNonce: ctx.nonce, currentDate: Math.floor(Date.parse(ctx.referenceTimeUtc) / 1000) };
const configuration = { passed: { instance: { hashAlg: "sha-256", verifier: "Ed25519 keys.issuer", kbVerifier: "Ed25519 payload.cnf.jwk" }, verifyOptions } };
try {
  await sdjwt.verify(token, verifyOptions);
  out({ ...base, inputSha256, verdict: "ACCEPT", rejection: null, callbackFaults, configuration });
} catch (e) {
  // origin "library" only for the library's own refusal: its exception type, or a JSON SyntaxError raised while the library parsed
  // the token (its stack passes through the library). Anything else is the adapter's or the runtime's problem.
  const throughLibrary = /node_modules[\\/]@sd-jwt[\\/]/.test(String(e?.stack ?? ""));
  const fromLibrary = e instanceof SDJWTException || (e instanceof SyntaxError && throughLibrary);
  out({ ...base, inputSha256, verdict: "REJECT", rejection: { errorClass: e?.constructor?.name ?? typeof e, origin: fromLibrary ? "library" : "adapter", message: String(e?.message ?? e).slice(0, 300) }, callbackFaults, configuration });
}
