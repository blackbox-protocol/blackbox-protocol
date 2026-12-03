// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  verifyAttestation,
  ed25519PublicKey,
  serializeKeyId,
  zeroizeSecretKey,
} from "../src/index.ts";
import type { CosignerInput, KeyId, TrustAnchorBundle, VerificationContext } from "../src/index.ts";
// S8-28 step 5: the internal legacy entry (stream ID optional); listed in packages/core/LEGACY-ISSUANCE-CALLERS.md
import { issueAttestation, issueAttestationWithSecretKeyCleanup, issueMultiSignerAttestation, issueMultiSignerAttestationWithSecretKeyCleanup, cosignAttestationWithSecretKeyCleanup } from "../src/index.ts";
import type { IssuanceInput, MultiSignerIssuanceInput } from "../src/index.ts";
// LEGACY BYTES on purpose: the first smoke test checks a stream-less (legacy) receipt, so it uses the internal legacy entry
// (listed in packages/core/LEGACY-ISSUANCE-CALLERS.md). Every other input carries a stream ID and goes through public issuance.
import { issueAttestation as issueLegacyAttestation } from "../src/legacy-issuance.ts";
import type { IssuanceInput as LegacyIssuanceInput } from "../src/legacy-issuance.ts";

test("smoke: sign + verify + tamper", () => {
  // 1) Deterministic 32-byte secret key + derived public key.
  const secretKey = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    secretKey[i] = i + 1;
  }
  const publicKey = ed25519PublicKey(secretKey);

  // 2) Issue an attestation.
  const issuanceInput: LegacyIssuanceInput = {
    issuerId: "smoke-test",
    keyVersion: 0,
    secretKey,
    publicKey,
    nonce: new Uint8Array(16),
    counter: 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([1, 2, 3, 4]),
  };
  const attestationBytes = issueLegacyAttestation(issuanceInput);

  // 3) Build verifier inputs.
  const keyId: KeyId = { issuerId: "smoke-test", keyVersion: 0 };
  const bundle: TrustAnchorBundle = {
    bundleVersion: 0,
    authorizedIssuers: [keyId],
    publicKeysByKeyId: new Map([[serializeKeyId(keyId), publicKey]]),
    revokedKeyIds: new Set<string>(),
  };
  const context: VerificationContext = {
    currentTimestamp: "2026-06-01T00:00:00Z",
  };

  const valid = verifyAttestation(attestationBytes, keyId, bundle, context);

  // 4) Assert all axes pass and composite is true.
  assert.equal(valid.composite, true, "valid composite must be true");
  assert.equal(valid.axes.cryptographic, true, "cryptographic axis must be true");
  assert.equal(valid.axes.semantic, true, "semantic axis must be true");
  assert.equal(valid.axes.authorization, true, "authorization axis must be true");
  assert.equal(valid.axes.temporal, true, "temporal axis must be true");
  assert.equal(valid.axes.revocation, true, "revocation axis must be true");
  // Legacy receipt (no streamId) in default legacy mode reports replay axis
  // as "not_evaluated" without flipping composite to false.
  assert.equal(
    valid.axes.replay,
    "not_evaluated",
    "legacy receipt under default legacy mode must report replay axis not_evaluated",
  );
  // Default chain mode is "legacy" — chain axis returns "not_evaluated" for any
  // receipt unless the caller opts into strict / genesis / sequence modes.
  assert.equal(
    valid.axes.chain,
    "not_evaluated",
    "default chain mode (legacy) must report chain axis not_evaluated",
  );

  // 5) Tamper the last byte of the envelope.
  const tampered = new Uint8Array(attestationBytes);
  tampered[tampered.length - 1] =
    (tampered[tampered.length - 1] as number) ^ 0xff;

  // 6) Verify the tampered envelope.
  const tamperedResult = verifyAttestation(tampered, keyId, bundle, context);

  // 7) Composite must be false; cryptographic AxisError must exist.
  assert.equal(tamperedResult.composite, false, "tampered composite must be false");
  const cryptoErr = tamperedResult.perAxisErrors.find(
    (e) => e.axis === "cryptographic",
  );
  assert.ok(cryptoErr, "expected a cryptographic AxisError on tampered envelope");
  // Surface the observed code via assert message so node:test reporter prints it.
  assert.ok(
    typeof cryptoErr.code === "string" && cryptoErr.code.length > 0,
    `expected non-empty cryptographic AxisError code; observed: ${String(cryptoErr.code)}`,
  );
  // Log the observed code/axis so the harness can capture them deterministically.
  console.log(
    `OBSERVED_AXIS=${cryptoErr.axis} OBSERVED_CODE=${cryptoErr.code}`,
  );
});

test("zeroizeSecretKey overwrites a 32-byte secret-key buffer with zeros", () => {
  const buf = new Uint8Array(32);
  for (let i = 0; i < 32; i++) buf[i] = (i + 1) & 0xff;
  zeroizeSecretKey(buf);
  for (let i = 0; i < 32; i++) {
    assert.equal(buf[i], 0, `byte ${String(i)} not zeroed`);
  }
});

test("zeroizeSecretKey preserves buffer instance identity (no reallocation)", () => {
  const buf = new Uint8Array(32).fill(0xab);
  const beforeBuffer = buf.buffer;
  const beforeByteOffset = buf.byteOffset;
  const beforeByteLength = buf.byteLength;
  zeroizeSecretKey(buf);
  assert.equal(buf.buffer, beforeBuffer, "underlying ArrayBuffer changed");
  assert.equal(buf.byteOffset, beforeByteOffset, "byteOffset changed");
  assert.equal(buf.byteLength, beforeByteLength, "byteLength changed");
});

test("zeroizeSecretKey is idempotent on an already-zero buffer", () => {
  const buf = new Uint8Array(32);
  zeroizeSecretKey(buf);
  zeroizeSecretKey(buf);
  for (let i = 0; i < 32; i++) assert.equal(buf[i], 0);
});

test("zeroizeSecretKey on an empty Uint8Array is a no-op", () => {
  const buf = new Uint8Array(0);
  zeroizeSecretKey(buf);
  assert.equal(buf.length, 0);
});

test("zeroizeSecretKey does not affect a sibling buffer", () => {
  const secret = new Uint8Array(32).fill(0xff);
  const publicData = new Uint8Array(32).fill(0x77);
  zeroizeSecretKey(secret);
  for (let i = 0; i < 32; i++) {
    assert.equal(secret[i], 0, `secret byte ${String(i)} not zeroed`);
    assert.equal(publicData[i], 0x77, `public byte ${String(i)} mutated`);
  }
});

test("zeroizeSecretKey only clears the typed-array window, not the rest of a shared ArrayBuffer", () => {
  const backing = new ArrayBuffer(64);
  const secretView = new Uint8Array(backing, 0, 32);
  const otherView = new Uint8Array(backing, 32, 32);
  for (let i = 0; i < 32; i++) {
    secretView[i] = 0xa5;
    otherView[i] = 0x5a;
  }
  zeroizeSecretKey(secretView);
  for (let i = 0; i < 32; i++) {
    assert.equal(secretView[i], 0, `secret view byte ${String(i)} not zeroed`);
    assert.equal(otherView[i], 0x5a, `sibling view byte ${String(i)} mutated`);
  }
});

test("zeroizeSecretKey works on a non-32-byte buffer (size-agnostic)", () => {
  const buf = new Uint8Array(64).fill(0x42);
  zeroizeSecretKey(buf);
  for (let i = 0; i < 64; i++) assert.equal(buf[i], 0);
});

test("issueAttestationWithSecretKeyCleanup zeroizes secretKey buffer on success", () => {
  const secretKey = new Uint8Array(32);
  for (let i = 0; i < 32; i++) secretKey[i] = (i + 41) & 0xff;
  const publicKey = ed25519PublicKey(secretKey);
  const input: IssuanceInput = {
    issuerId: "issue-cleanup-success",
    keyVersion: 0,
    secretKey,
    publicKey,
    nonce: new Uint8Array(16),
    counter: 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([1, 2, 3, 4]),
    streamId: "smoke-176",
  };
  const envelope = issueAttestationWithSecretKeyCleanup(input);
  assert.ok(envelope.length > 0, "envelope must be non-empty on success");
  for (let i = 0; i < 32; i++) {
    assert.equal(secretKey[i], 0, `secretKey byte ${String(i)} not zeroized after successful sign`);
  }
});

test("issueAttestationWithSecretKeyCleanup zeroizes secretKey buffer on failure", () => {
  const secretKey = new Uint8Array(32);
  for (let i = 0; i < 32; i++) secretKey[i] = (i + 53) & 0xff;
  const publicKey = ed25519PublicKey(secretKey);
  const badInput: IssuanceInput = {
    issuerId: "issue-cleanup-failure",
    keyVersion: 0,
    secretKey,
    publicKey,
    nonce: new Uint8Array(8), // invalid → IssuanceError
    counter: 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([1, 2, 3, 4]),
    streamId: "smoke-198",
  };
  let threw = false;
  try {
    issueAttestationWithSecretKeyCleanup(badInput);
  } catch {
    threw = true;
  }
  assert.equal(threw, true, "expected IssuanceError on invalid nonce length");
  for (let i = 0; i < 32; i++) {
    assert.equal(secretKey[i], 0, `secretKey byte ${String(i)} not zeroized after failed sign`);
  }
});

test("issueAttestationWithSecretKeyCleanup does not overwrite non-secret buffers (payload, nonce, publicKey)", () => {
  const secretKey = new Uint8Array(32);
  for (let i = 0; i < 32; i++) secretKey[i] = (i + 11) & 0xff;
  const publicKey = ed25519PublicKey(secretKey);
  const publicKeyCopy = new Uint8Array(publicKey);
  const nonce = new Uint8Array(16);
  for (let i = 0; i < 16; i++) nonce[i] = (i + 100) & 0xff;
  const nonceCopy = new Uint8Array(nonce);
  const payload = new Uint8Array([0x11, 0x22, 0x33, 0x44, 0x55]);
  const payloadCopy = new Uint8Array(payload);
  const input: IssuanceInput = {
    issuerId: "issue-cleanup-isolation",
    keyVersion: 0,
    secretKey,
    publicKey,
    nonce,
    counter: 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload,
    streamId: "smoke-cleanup-isolation",
  };
  issueAttestationWithSecretKeyCleanup(input);
  for (let i = 0; i < 32; i++) {
    assert.equal(publicKey[i], publicKeyCopy[i], `publicKey byte ${String(i)} mutated by cleanup`);
  }
  for (let i = 0; i < 16; i++) {
    assert.equal(nonce[i], nonceCopy[i], `nonce byte ${String(i)} mutated by cleanup`);
  }
  for (let i = 0; i < payload.length; i++) {
    assert.equal(payload[i], payloadCopy[i], `payload byte ${String(i)} mutated by cleanup`);
  }
});

test("issueMultiSignerAttestationWithSecretKeyCleanup zeroizes body and every cosigner secretKey on success", () => {
  const bodySecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bodySecret[i] = (i + 13) & 0xff;
  const bodyPublic = ed25519PublicKey(bodySecret);
  const co1Secret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) co1Secret[i] = (i + 31) & 0xff;
  const co1Public = ed25519PublicKey(co1Secret);
  const co2Secret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) co2Secret[i] = (i + 47) & 0xff;
  const co2Public = ed25519PublicKey(co2Secret);
  const input: MultiSignerIssuanceInput = {
    issuerId: "multi-cleanup-body",
    keyVersion: 0,
    secretKey: bodySecret,
    publicKey: bodyPublic,
    nonce: new Uint8Array(16),
    counter: 1n,
    timestamp: "2026-06-05T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([0xde, 0xad]),
    streamId: "smoke-264",
    cosigners: [
      { issuerId: "multi-cleanup-co1", keyVersion: 0, secretKey: co1Secret, publicKey: co1Public },
      { issuerId: "multi-cleanup-co2", keyVersion: 0, secretKey: co2Secret, publicKey: co2Public },
    ],
  };
  const envelope = issueMultiSignerAttestationWithSecretKeyCleanup(input);
  assert.ok(envelope.length > 0, "envelope must be non-empty on success");
  for (let i = 0; i < 32; i++) {
    assert.equal(bodySecret[i], 0, `body secretKey byte ${String(i)} not zeroized`);
    assert.equal(co1Secret[i], 0, `cosigner[0] secretKey byte ${String(i)} not zeroized`);
    assert.equal(co2Secret[i], 0, `cosigner[1] secretKey byte ${String(i)} not zeroized`);
  }
});

test("issueMultiSignerAttestationWithSecretKeyCleanup zeroizes body and every cosigner secretKey on failure", () => {
  const bodySecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bodySecret[i] = (i + 17) & 0xff;
  const bodyPublic = ed25519PublicKey(bodySecret);
  const co1Secret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) co1Secret[i] = (i + 23) & 0xff;
  const co1Public = ed25519PublicKey(co1Secret);
  const badInput: MultiSignerIssuanceInput = {
    issuerId: "multi-cleanup-body-fail",
    keyVersion: 0,
    secretKey: bodySecret,
    publicKey: bodyPublic,
    nonce: new Uint8Array(4), // invalid → IssuanceError
    counter: 1n,
    timestamp: "2026-06-05T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([0xbe, 0xef]),
    streamId: "smoke-295",
    cosigners: [
      { issuerId: "multi-cleanup-co1-fail", keyVersion: 0, secretKey: co1Secret, publicKey: co1Public },
    ],
  };
  let threw = false;
  try {
    issueMultiSignerAttestationWithSecretKeyCleanup(badInput);
  } catch {
    threw = true;
  }
  assert.equal(threw, true, "expected IssuanceError on invalid nonce length");
  for (let i = 0; i < 32; i++) {
    assert.equal(bodySecret[i], 0, `body secretKey byte ${String(i)} not zeroized after failed multi-sign`);
    assert.equal(co1Secret[i], 0, `cosigner[0] secretKey byte ${String(i)} not zeroized after failed multi-sign`);
  }
});

test("cosignAttestationWithSecretKeyCleanup zeroizes cosigner secretKey buffer on success", () => {
  const bodySecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bodySecret[i] = (i + 13) & 0xff;
  const bodyPublic = ed25519PublicKey(bodySecret);
  const envelope = issueMultiSignerAttestation({
    issuerId: "cosign-cleanup-body",
    keyVersion: 0,
    secretKey: bodySecret,
    publicKey: bodyPublic,
    nonce: new Uint8Array(16),
    counter: 1n,
    timestamp: "2026-06-05T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([0xde, 0xad]),
    streamId: "smoke-326",
  });

  const coSecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) coSecret[i] = (i + 71) & 0xff;
  const coPublic = ed25519PublicKey(coSecret);
  const cosigner: CosignerInput = {
    issuerId: "cosign-cleanup-co",
    keyVersion: 0,
    secretKey: coSecret,
    publicKey: coPublic,
  };
  const cosigned = cosignAttestationWithSecretKeyCleanup(envelope, cosigner);
  assert.ok(cosigned.length > envelope.length, "cosigned envelope must grow");
  for (let i = 0; i < 32; i++) {
    assert.equal(coSecret[i], 0, `cosigner secretKey byte ${String(i)} not zeroized after successful cosign`);
  }
});

test("cosignAttestationWithSecretKeyCleanup zeroizes cosigner secretKey buffer on failure", () => {
  const garbage = new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x04]);
  const coSecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) coSecret[i] = (i + 89) & 0xff;
  const coPublic = ed25519PublicKey(coSecret);
  const cosigner: CosignerInput = {
    issuerId: "cosign-cleanup-fail-co",
    keyVersion: 0,
    secretKey: coSecret,
    publicKey: coPublic,
  };
  let threw = false;
  try {
    cosignAttestationWithSecretKeyCleanup(garbage, cosigner);
  } catch {
    threw = true;
  }
  assert.equal(threw, true, "expected IssuanceError on malformed envelope");
  for (let i = 0; i < 32; i++) {
    assert.equal(coSecret[i], 0, `cosigner secretKey byte ${String(i)} not zeroized after failed cosign`);
  }
});

test("issueMultiSignerAttestation does not mutate caller-owned body or cosigner secretKey buffers (documented contract)", () => {
  const bodySecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bodySecret[i] = (i + 13) & 0xff;
  const bodySecretCopy = new Uint8Array(bodySecret);
  const bodyPublic = ed25519PublicKey(bodySecret);
  const coSecret = new Uint8Array(32);
  for (let i = 0; i < 32; i++) coSecret[i] = (i + 71) & 0xff;
  const coSecretCopy = new Uint8Array(coSecret);
  const coPublic = ed25519PublicKey(coSecret);
  issueMultiSignerAttestation({
    issuerId: "multi-noncleanup-body",
    keyVersion: 0,
    secretKey: bodySecret,
    publicKey: bodyPublic,
    nonce: new Uint8Array(16),
    counter: 1n,
    timestamp: "2026-06-05T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([0xde, 0xad]),
    streamId: "smoke-386",
    cosigners: [
      { issuerId: "multi-noncleanup-co", keyVersion: 0, secretKey: coSecret, publicKey: coPublic },
    ],
  });
  for (let i = 0; i < 32; i++) {
    assert.equal(bodySecret[i], bodySecretCopy[i], `body secretKey mutated at byte ${String(i)}`);
    assert.equal(coSecret[i], coSecretCopy[i], `cosigner secretKey mutated at byte ${String(i)}`);
  }
});

test("issueAttestation does not mutate caller-owned secretKey buffer (documented contract)", () => {
  const secretKey = new Uint8Array(32);
  for (let i = 0; i < 32; i++) secretKey[i] = (i + 1) & 0xff;
  const beforeCopy = new Uint8Array(secretKey);
  const publicKey = ed25519PublicKey(secretKey);
  const issuanceInput: IssuanceInput = {
    issuerId: "zeroize-contract-test",
    keyVersion: 0,
    secretKey,
    publicKey,
    nonce: new Uint8Array(16),
    counter: 0n,
    timestamp: "2026-06-01T00:00:00Z",
    bundleVersion: 0,
    payload: new Uint8Array([1, 2, 3, 4]),
    streamId: "smoke-411",
  };
  issueAttestation(issuanceInput);
  for (let i = 0; i < 32; i++) {
    assert.equal(
      secretKey[i],
      beforeCopy[i],
      `issueAttestation must not silently mutate caller-owned secretKey at byte ${String(i)}`,
    );
  }
});

