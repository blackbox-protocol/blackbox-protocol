# Errata: SD-JWT corpus v2.3

Copyright Black Box Protocol. This file corrects stale text in frozen files without changing them: a frozen byte is never rewritten, and this file sits outside every frozen corpus folder, so no manifest or root changes.

## E1: profile `appliesTo` names v2.2
- **Where:** `sdjwt-v2.3/PROFILE-CF2-P3.json`, field `appliesTo` (line 4).
- **Stale text:** "the 12 cases of BBP-SDJWT-CORPUS-v2.2 only; CF2-P2 still governs v2.1".
- **Why it is stale:** the v2.3 profile was copied from v2.2 with one word reworded in the `trustedIssuer` reason. Every other byte, including `appliesTo`, was kept unchanged (test CF23-02 pins this).
- **Authoritative field:** for a v2.3 case, the governing profile is the per-case `profile` field of that case's row in `sdjwt-v2.3/CORPUS.json`. That field holds `{ "id": "CF2-P3", "file": "PROFILE-CF2-P3.json", "sha256": "28e9f6114215342420fa841a149f0f2797834180c2d8b6ca195e8938d3bb6e65" }` for all 12 cases (test CF23-05). Which corpus each profile covers, and its matrix column, are declared in `PROFILE-DECLARATION-v1.json`.
- **Rule for consumers:** a grader or tool must take the profile from the per-case field and must not read `appliesTo`. At commit 11f1bb0 no code gates behaviour on `appliesTo` (V23-ACCEPT D-1 check).
- **Effect on results:** none. The parameter values are those of v2.2 CF2-P3, and the expected results do not depend on this field.

## E2: CF2-V01 construction note calls the `typ` value an input choice
- **Where:** `sdjwt-v2.3/CORPUS.json`, the CF2-V01 row, `constructionNotes` (line 334).
- **Stale text:** "the typ value is an input choice of this corpus; which value an edition requires is part of the missing source".
- **Why it is stale:** the note was written for corpus v2, before draft-ietf-oauth-sd-jwt-vc-26 was held. `cf2-generate.ts` wrote it, and `cf22-generate.ts` and `cf23-generate.ts` carried it forward unchanged. The source is now held: v2.3 `EXPECTATIONS.json` lists it in `specSourcesPresent` with its SHA-256 (`9d492e0a…2f30`).
- **Authoritative source:** the `issuerTypVc` parameter of `sdjwt-v2.3/PROFILE-CF2-P3.json`: "dc+sd-jwt (draft-ietf-oauth-sd-jwt-vc-26 Section 2.2.1), applied only to SDJWT-VC-PROFILE cases", class SPEC-NORMATIVE. The `typ` value of CF2-V01 is therefore the value the profile requires, not a free input choice.
- **Effect on results:** none. No code or test reads `constructionNotes` (EXPORT-1 consumer check), and the CF2-V01 outcome and grounds are in `EXPECTATIONS.json`.

## E3: `v1.pinnedBy` names v2.2
- **Where:** `sdjwt-v2.3/EXPECTATIONS.json`, field `v1.pinnedBy` (line 38).
- **Stale text:** "sdjwt-v2/V1-PIN.json (referenced by hash; not copied into v2.2)".
- **Why it is stale:** the whole `v1` object was copied from the v2.2 expectations when the v2.3 expectations were pre-registered. The sentence is true of v2.3 as well, but it names the wrong corpus version.
- **Authoritative source:** `v1.v1PinSha256` (`af79c9711f5a0fb118ddbf9b671e1c095b3ed7a4f5d3928ea7eca7ce5a62739b`), which equals the SHA-256 of `sdjwt-v2/V1-PIN.json`, and the `composition.v1` line of `sdjwt-v2.3/CORPUS.json`: "pinned by hash in EXPECTATIONS.json (v1PinSha256); V1-PIN.json is not copied". The v2.3 folder holds no `V1-PIN.json` (test CF23-01).
- **Effect on results:** none. `pinnedBy` is a free-text pointer, no code or test reads it, and the v1 expectations stay as registered in W1e-SDJWT-CORPUS-v1.

## E4: CF2-V01 `profileFamily` omits RFC 9901
- **Where:** `sdjwt-v2.3/CORPUS.json`, the CF2-V01 row, `profileFamily` (line 316). The same wording appears in `PROFILE-DECLARATION-v1.json` (line 27).
- **Stale text:** "SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-26) plus TEST-PROFILE POLICY (CF2-P3)".
- **Why it is incomplete:** the label names the draft and the test-profile policy but not RFC 9901. The CF2-P3 parameters, several of which cite RFC 9901 Section 7, apply to CF2-V01 as they do to every v2.3 case. The V23-ACCEPT independent review noted this, and also attributed an RFC 9901 processing requirement to the draft. That reading of the draft was not checked in EXPORT-1 and is not relied on here.
- **Authoritative source:** the per-case `profile` field of the CF2-V01 row (`CF2-P3`, `PROFILE-CF2-P3.json`, sha256 `28e9f611…6e65`, test CF23-05), together with the CF2-P3 parameter list. `profileFamily` is a descriptive label. Test CF23-05 checks only its prefix.
- **Effect on results:** none. No code selects a profile or a check from `profileFamily`.

## Consumer checks
- **E1:** V23-ACCEPT task 3, at commit 11f1bb0.
- **E2–E4:** EXPORT-1 task 1, at commit 7c18e67. No consumer gates grading, execution or expected results on any of the four strings. One test pins a prefix of `profileFamily`, and the generators copy the strings forward.
- **Older corpora:** the same E2 and E3 texts also appear in the superseded v2 and v2.2 files. `VERSIONS.md` records that frozen files are not edited.
