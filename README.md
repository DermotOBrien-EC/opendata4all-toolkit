# opendata4all

[![CI](https://github.com/DermotOBrien-EC/opendata4all-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/DermotOBrien-EC/opendata4all-toolkit/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](package.json)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](package.json)

opendata4all is a local-first toolkit for voluntary donation of AI interaction
data for open research.

The project is designed to help people review, redact, consent to, and package
their own user/LLM/tool interaction data without tying the format to one model
provider, IDE, chat product, or agent harness.

## Principles

- Explicit opt-in only.
- Local redaction and preview before upload or publication.
- Consent must be informed, granular, recorded, and revocable.
- Raw AI interaction logs are treated as high-risk personal data by default.
- Redacted data is not described as anonymous unless an anonymization assessment
  supports that claim.
- Public release is reserved for low-risk, consent-compatible records,
  aggregates, labels, examples, or synthetic data.
- Record-level data should default to controlled research access.
- No scraping of private app internals, network traffic, tokens, cookies,
  browser state, or undocumented platform storage.

## Status

Version 0.3.0: a working end-to-end pipeline. Schemas and governance docs;
importers for plain JSONL, OpenAI API app logs, and Codex/Claude Code hook
logs; deterministic risk scanning with canary-tested detectors; fail-closed
allowlist redaction (drop, don't mask); manifests and dataset cards; a full
consent lifecycle (draft, activate, withdraw) bound to exact manifest bytes;
ed25519 package signing that doubles as consent-affirmation evidence; and
gated public Hugging Face publishing. Every stage is local except the final
explicit publish command. See the [Changelog](CHANGELOG.md) and the
[MVP Roadmap](docs/mvp-roadmap.md) for what is next.

## Planned Architecture

```text
adapter
  -> local encrypted staging
  -> normalize to OD4A events
  -> classify and score risk
  -> redact locally
  -> preview package
  -> record consent receipt
  -> build signed release package
  -> optional controlled upload
```

The canonical format is an append-only event log. Analytics and publication
formats are derived from that log, usually JSONL for interchange and Parquet for
research queries.

## Documentation

- [Architecture](docs/architecture.md)
- [CLI](docs/cli.md)
- [Privacy Model](docs/privacy-model.md)
- [Consent Model](docs/consent-model.md)
- [Adapter Strategy](docs/adapter-strategy.md)
- [Dataset Package Specification](docs/dataset-package-spec.md)
- [Signing](docs/signing.md)
- [Controlled Access Policy Template](docs/controlled-access-policy-template.md)
- [Data Use Agreement Template](docs/data-use-agreement-template.md)
- [Validation](docs/validation.md)
- [MVP Roadmap](docs/mvp-roadmap.md)
- [Governance](GOVERNANCE.md)
- [Security](SECURITY.md)
- [Technical Report](report/technical-report.md): full architecture, data
  handling, sharing surface, and permissions model (also as
  [PDF](report/technical-report.pdf))
- [Changelog](CHANGELOG.md)

## Install

```bash
npm install -g opendata4all   # od4a on your PATH
# or work from the checkout (also enables `od4a validate` repository checks):
git clone https://github.com/DermotOBrien-EC/opendata4all-toolkit
node opendata4all-toolkit/bin/od4a.mjs help
```

The npm package ships the CLI, `lib/`, schemas, and docs. The repository
check scripts and example fixtures (including redaction canaries, which are
deliberately scanner-triggering) stay in the git checkout.

The `od4a` CLI currently supports local package, redaction, validation, consent,
risk review, and first adapter commands. Each package holds exactly one
imported source; imports refuse to overwrite existing events, so use one
package per source log:

```bash
od4a init od4a-claude-package
od4a import-claude-code-hook ./claude-code-hook-log.jsonl od4a-claude-package

od4a init od4a-codex-package
od4a import-codex-hook ./codex-hook-log.jsonl od4a-codex-package

od4a init od4a-package
od4a import ./records.jsonl od4a-package        # or import-openai-api
od4a scan od4a-package
od4a preview od4a-package
od4a report od4a-package
od4a validate-package od4a-package
od4a validate-events od4a-package
od4a manifest od4a-package
od4a dataset-card od4a-package
od4a derive-tables od4a-package
od4a consent-draft od4a-package
od4a validate-consent od4a-package/receipts/consent-draft.json od4a-package
od4a activate-consent od4a-package/receipts/consent-draft.json od4a-package --withdrawal-email you@example.org
od4a redact od4a-package od4a-redacted-package
od4a export od4a-package
od4a withdraw-consent od4a-package/receipts/active-consent.json

od4a keygen ~/keys/od4a-signing-key.pem
od4a sign od4a-package --key ~/keys/od4a-signing-key.pem
od4a verify-signature od4a-package

od4a hf-sample examples/minimal-package ./hf-sample
od4a publish-hf examples/minimal-package --repo your-hf-name/od4a-example --dry-run
od4a publish-hf examples/minimal-package --repo your-hf-name/od4a-example --yes
od4a validate
od4a inspect examples/minimal-package
```

See [docs/cli.md](docs/cli.md) for per-command behavior, exit codes, and the
manual review steps required to promote a package from `local_review` to a
distributable release tier (the CLI deliberately cannot mint a publishable
manifest on its own).

`od4a redact` is a local-only allowlist projector. It writes a new package,
drops raw data and extensions, hashes direct IDs including consent receipt IDs,
keeps only known envelope vocabularies plus derived data facts, drops input
redaction annotations, and suppresses records that cannot be independently
verified as public-safe. Public Hugging Face sample/publish gates also reject
redaction reports that still require review or contain suppressed records,
require a valid ed25519 package signature over the manifest and receipt bytes
(see [docs/signing.md](docs/signing.md)), and sweep the whole `receipts/` tree
recursively: a withdrawn or otherwise terminal consent receipt blocks
publication at any depth even when the manifest is stale.

## Repository Layout

- `bin/od4a.mjs`: CLI entry point (argument parsing, command dispatch, and
  exit-code mapping only).
- `lib/`: the implementation as dependency-free ES modules (adapters,
  packaging, risk scanning, redaction, consent, Hugging Face publishing, and
  event envelope validation).
- `schemas/`: JSON Schema definitions for interaction events, consent
  receipts, redaction reports, package manifests, and package signatures.
- `scripts/`: repository checks (schema, schema-version, example, secret,
  policy, CLI regression, and template validation). `npm run validate` runs
  all of them; CI runs the same suite.
- `examples/`: synthetic fixture packages, adapter fixtures, and redaction
  canaries. No real donated data.
- `docs/`: architecture, privacy, consent, adapter, validation, and roadmap
  documentation.

## Data protection

opendata4all is designed to support the principles of the EU General Data Protection Regulation (GDPR). It is a tool, not a compliance guarantee: whoever collects or publishes donations is the controller and needs their own legal basis, transparency notice and, where required, a data protection impact assessment (DPIA). The project has not had a formal legal review.

How the design maps to GDPR principles:

- **Data protection by design and by default (Art. 25):** scanning and redaction run locally; redaction is fail-closed (fields not on the allowlist are dropped, not masked); nothing leaves the machine until an explicit publish command.
- **Consent (Art. 7):** consent receipts are informed, granular and recorded, bound to the exact manifest bytes, and can be withdrawn.
- **Data minimisation and purpose limitation (Art. 5):** allowlist projection keeps only known fields, and release tiers separate public, controlled-research and quarantined data.
- **Special categories of data (Art. 9):** sensitive or highly identifying records are routed to controlled access or quarantine, never to public release.
- **Anonymisation (Recital 26):** redacted data is not described as anonymous without a separate anonymisation assessment, and pseudonymised data is treated as personal data.

Limits: withdrawing consent blocks future publication of a package, but it cannot recall copies that have already been published or downloaded. See [docs/privacy-model.md](docs/privacy-model.md) and [docs/consent-model.md](docs/consent-model.md).

## License

Code is licensed under Apache-2.0. Dataset releases, examples, schemas, docs,
and donated records may use different terms. See
[GOVERNANCE.md](GOVERNANCE.md) for the intended split-license posture.
