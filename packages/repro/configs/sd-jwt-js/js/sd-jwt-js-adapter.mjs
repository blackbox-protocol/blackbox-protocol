// LF2 process adapter for @sd-jwt/core 0.19.0. Pre-registration: items/launch/LF2-PROCESS-ADAPTERS-PREREG.md.
// Calls the library's own verify ONCE with a fixed configuration; adds no check of its own; prints one JSON line.
// Usage: node sd-jwt-js-adapter.mjs <corpusDir> <corpusId> <caseId> <inputRel>
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { join } from "node:path";
import { SDJwtInstance } from "@sd-jwt/core";
import { SDJWTException } from "@sd-jwt/utils";
import { digest } from "@sd-jwt/crypto-nodejs";
const [corpusDir, corpusId, caseId, inputRel] = process.argv.slice(2);
const out = (o) => process.stdout.write(JSON.stringify(o) + "\n");
const base = { schema: "bb-eu-adapter-result-2", adapterId: "sd-jwt-js", library: { name: "@sd-jwt/core", version: "0.19.0" }, corpusId, caseId };
const bytes = readFileSync(join(corpusDir, inputRel));
const inputSha256 = createHash("sha256").update(bytes).digest("hex");
const token = bytes.toString("utf8").trim();
const ctx = JSON.parse(readFileSync(join(corpusDir, "context.json"), "utf8"));
const keys = JSON.parse(readFileSync(join(corpusDir, "keys.public.json"), "utf8"));
// A5/A7 (45): the callbacks never throw, but every false they return is labelled in callbackFaults, with one of three codes:
//   HOLDER_KEY_ABSENT        the library handed the callback no cnf.jwk object (it did not itself require cnf) -> runner rule 4b, NOT_SUPPORTED
//   KEY_TYPE_OUTSIDE_PROFILE the key loaded but is not Ed25519 (a credential property outside this EdDSA-only configuration) -> rule 4b, NOT_SUPPORTED
//   KEY_LOAD_FAILED          a jwk object was present but the adapter could not load it -> rule 5b, ERROR
//   VERIFY_CALL_THREW        the verify primitive threw -> rule 5b, ERROR
// Only a verify call that completed and returned false is a signature failure.
const callbackFaults = [];
const edVerifier = (jwk, role) => async (data, sig) => {
  if (jwk === null || typeof jwk !== "object" || Array.isArray(jwk)) { callbackFaults.push({ role, reason: "HOLDER_KEY_ABSENT", detail: `jwk is ${jwk === null ? "null" : Array.isArray(jwk) ? "an array" : typeof jwk}` }); return false; }
  let key; try { key = createPublicKey({ key: jwk, format: "jwk" }); } catch (e) { callbackFaults.push({ role, reason: "KEY_LOAD_FAILED", detail: String(e?.message ?? e).slice(0, 200) }); return false; }
  if (key.asymmetricKeyType !== "ed25519") { callbackFaults.push({ role, reason: "KEY_TYPE_OUTSIDE_PROFILE", detail: `key type ${String(key.asymmetricKeyType)}; this configuration verifies Ed25519 only` }); return false; }
  try { return edVerify(null, Buffer.from(data), key, Buffer.from(sig, "base64url")); } catch (e) { callbackFaults.push({ role, reason: "VERIFY_CALL_THREW", detail: String(e?.message ?? e).slice(0, 200) }); return false; }
};
const configuration = {
  enforced: ["issuer signature with keys.public.json issuer (verifier callback)", "key binding required (kb verifier; holder key from cnf.jwk via the library's payload)", "KB-JWT nonce = context.nonce (keyBindingNonce)", "current time = context.referenceTimeUtc (currentDate)"],
  notEnforced: ["KB-JWT aud (no library option)", "KB-JWT iat window 300 s (no library option)", "accepted JWS algorithms EdDSA only (no library option)", "issuer typ (no library option)", "trusted iss value (no library option)"],
};
const sdjwt = new SDJwtInstance({
  hasher: digest, hashAlg: "sha-256",
  verifier: edVerifier(keys.issuer, "issuer"),
  // the library hands the KB verifier the issuer payload; the holder key is read from its cnf.jwk (library-provided data)
  kbVerifier: async (data, sig, payload) => edVerifier(payload?.cnf?.jwk, "holder")(data, sig),
});
const verifyOptions = { keyBindingNonce: ctx.nonce, currentDate: Math.floor(Date.parse(ctx.referenceTimeUtc) / 1000) };
configuration.passed = { instance: { hashAlg: "sha-256", hasher: "@sd-jwt/crypto-nodejs digest", verifier: "Ed25519 keys.issuer", kbVerifier: "Ed25519 payload.cnf.jwk" }, verifyOptions };
try {
  await sdjwt.verify(token, verifyOptions);
  out({ ...base, inputSha256, verdict: "ACCEPT", rejection: null, callbackFaults, configuration });
} catch (e) {
  const stack = String(e?.stack ?? ""); const libRe = /node_modules[\\/]@sd-jwt[\\/]/;
  out({ ...base, inputSha256, verdict: "REJECT", rejection: { errorClass: e?.constructor?.name ?? typeof e, libraryErrorClass: e instanceof SDJWTException,
    raisedInLibrary: libRe.test(stack.split("\n")[1] ?? ""), throughLibrary: libRe.test(stack), message: String(e?.message ?? e).slice(0, 500) }, callbackFaults, configuration });
}
