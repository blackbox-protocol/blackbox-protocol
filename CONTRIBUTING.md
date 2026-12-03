# Contributing

Thank you for your interest in contributing to blackbox. This document gives contributors a concise onboarding guide for working on the project safely and accurately.

## Project status

- blackbox is **source-visible and pre-publication**. The packages are not yet on npm.
- **npm publication is deferred** until the dedicated release path lands.
- **`@blackbox/gate` publication is deferred.** The optional enforcement package (not in this release) is exercised by tests and connectors in the private tree but is not on npm.
- **blackbox is not externally audited yet.** No external security review has been completed.
- Contributors should **avoid adding claims** that imply certification, compliance, formal audit, or guaranteed security.

## Development setup

The project uses `pnpm` workspaces. Common commands, from the repository root:

- Install dependencies: `pnpm install`
- Build all packages: `pnpm -r build`
- Run the test suite: `pnpm -r test`
- Run type checks: `pnpm -r exec tsc --noEmit`
- Run the browser smoke test: `pnpm --filter @blackbox/core test:browser`
- Print CLI help: `node packages/cli/dist/cli.js --help`

If `pnpm` is not installed, see the install steps in [README.md](README.md).

## Before opening a change

- **Keep changes narrow.** One concern per change.
- **Avoid unrelated dependency updates** unless the change requires them.
- **Avoid generated-file churn** unless the change requires it. Regenerate `packages/cli/dist/cli.js` only when the source warrants it.
- **Do not mix** documentation, source, workflow, dependency, and package-manifest changes in the same proposal unless there is a clear reason.
- **Preserve deterministic outputs** where applicable. Receipts, transcripts, and the CLI bundle are expected to be byte-identical across rebuilds on the same toolchain.
- **Avoid adding secrets, live credentials, or private environment details** to source, tests, fixtures, or documentation.
- **Verify scanner-sensitive language** before proposing public docs. See the documentation guidance below.

## Documentation and claim control

- **Use restrained wording.** Describe what the code and docs actually do.
- **Do not claim** external audit, certification, compliance, formal security assessment, or guaranteed security.
- **Keep the npm and `@blackbox/gate` publication deferrals accurate** unless the release posture changes. (The Gate is not distributed in v1.0.)
- **Use "tamper-evident"** rather than stronger claims about tamper resistance.
- Where the substrate's posture is in scope, point readers to the existing public documents:
  - [SECURITY.md](SECURITY.md)
  - [THREAT-MODEL.md](THREAT-MODEL.md)
  - [FAQ.md](FAQ.md)
  - [KEY-ROTATION-AND-REVOCATION.md](KEY-ROTATION-AND-REVOCATION.md)
  - [SCHEMA.cddl](SCHEMA.cddl)

## Security reports

- **Do not open public issues** for suspected vulnerabilities when the report includes sensitive details.
- **Follow [SECURITY.md](SECURITY.md)** for the disclosure process and contact details.
- **Use synthetic proof-of-concept material only.** Do not attach live keys, real-world signed receipts from production systems, or any other sensitive data.
- **Do not include secrets, private keys, production data, or live credentials** anywhere in a report.

## Pull request checklist

Please confirm the following before opening a pull request:

- [ ] The scope is narrow and the change addresses one concern.
- [ ] Tests and type checks relevant to the change have been run locally.
- [ ] Any generated output drift is intentional, or there is no drift.
- [ ] Public-facing language is accurate and restrained.
- [ ] No secrets, live credentials, or private filesystem paths appear in the change.
- [ ] No unrelated package-manifest or lockfile changes are included.
- [ ] No publication, release, tag, or npm action is implied by the change.

## Related documents

- [README.md](README.md) — project overview and a short walkthrough.
- [SECURITY.md](SECURITY.md) — security policy and vulnerability reporting.
- [THREAT-MODEL.md](THREAT-MODEL.md) — assets, trust boundaries, in-scope and out-of-scope risks.
- [FAQ.md](FAQ.md) — plain-English answers to common questions.
- [KEY-ROTATION-AND-REVOCATION.md](KEY-ROTATION-AND-REVOCATION.md) — public guidance on key custody, rotation, and revocation.
- [SCHEMA.cddl](SCHEMA.cddl) — CDDL schema for the public receipt and bundle shapes.
- [docs/compliance/](docs/compliance/) — descriptive compliance narratives.
