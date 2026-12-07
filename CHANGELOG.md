# Changelog

Notable changes to opendata4all. The project adheres to
[Semantic Versioning](https://semver.org/) and the spirit of
[Keep a Changelog](https://keepachangelog.com/).

## [0.3.0] — 2026-07-06

### Added

- **ed25519 package signing** (`keygen`, `sign`, `verify-signature`): the
  signature covers the manifest hash plus the exact bytes of every listed
  consent receipt and redaction report, so it doubles as consent-affirmation
  evidence. The `hf-sample`/`publish-hf` gates now require a valid signature
  and fail closed on missing, malformed, invalid, or stale signatures.
  New `schemas/package-signature.schema.json`; public_release example
  packages carry verified signatures; `docs/signing.md`.
- **Guided consent activation** (`activate-consent`): turns a draft receipt
  into an active one bound to the exact current manifest bytes, requires an
  actionable withdrawal path, and refuses non-drafts and release-tier drift.
- **Signer pinning** (`verify-signature --trusted-keys <file>`): a
  fingerprint allowlist for verifiers, failing closed on malformed or empty
  pin files.
- **Broader risk detectors**: JWT, Slack, Stripe (secret/restricted keys),
  GCP API key, and Azure storage key (high severity); conservative phone
  number detection (medium). Each with synthetic canary fixtures and
  repo-scan parity.
- **Real hook payload support**: `import-codex-hook` understands Codex's
  actual `notify` interface (`agent-turn-complete` with kebab-case fields),
  mapping each carried message to its own event; documented Claude Code
  hook shapes (PostToolUse `tool_response`, Edit `tool_input`, `Stop`,
  `Notification`) are pinned by regression tests.
- **npm distribution**: the package is publishable as `opendata4all` with a
  strict `files` allowlist (`bin`, `lib`, `schemas`, `docs`, `NOTICE`);
  examples and repository check scripts deliberately stay in the git
  checkout, and `od4a validate` says so when run from an npm install.
- `report/technical-report.{md,tex,pdf}`: a full technical report of the
  architecture, data handling, sharing surface, and permissions model.

### Fixed

- The consent receipts sweep now walks `receipts/` recursively and
  fail-closed: withdrawal records in nested directories, with non-lowercase
  extensions, or alongside unparseable files can no longer be missed by the
  publish gates. `withdraw-consent` refuses to write the withdrawal record
  where the gates cannot see it.
- Timestamps are strict everywhere: ISO 8601 with explicit timezone and
  real calendar components (no more `Date.parse` rollover of impossible
  dates), and numeric epochs only within unambiguous 2000–2100 windows.
  Ambiguous inputs fail the import instead of recording a plausible guess.
- Harness `Notification` hook records import as system-actor events instead
  of being mislabeled as donor messages.

## [0.2.0] — 2026-07-06

### Changed

- `od4a redact` rewritten as a fail-closed **allowlist projector**: records
  are rebuilt from provably safe derived facts (drop-not-mask), salted-hash
  IDs, independent per-record verification with Unicode canonicalization,
  and suppression (exit 3) for anything unverifiable.
- The CLI monolith was modularized into ten dependency-free `lib/` ES
  modules behind a thin `bin/od4a.mjs` dispatcher, with byte-identical
  behavior pinned by the regression suite.

### Added

- `od4a validate-events`: hand-rolled envelope validation for canonical
  events, mirroring the JSON schema.

### Fixed

- Fail-closed gaps: withdrawn consent receipts block publishing even with a
  stale manifest; imports refuse to overwrite existing canonical JSONL;
  adapters never fabricate event times.

## [0.1.0] — 2026-06-29 … 2026-07-01

Initial foundation: the five design principles; JSON schemas for
interaction events, consent receipts, redaction reports, and package
manifests; `od4a` CLI with package scaffolding, JSONL import/export,
OpenAI/Codex/Claude Code adapters, deterministic risk scanning with
redaction canaries, preview/report/validate commands, manifest and dataset
card generation, consent draft/validate/withdraw, derived tables, local
Hugging Face sample materialization and gated public dataset publishing;
seven-script repository validation suite and install-free CI.

[0.3.0]: https://github.com/DermotOBrien-EC/opendata4all-toolkit/releases/tag/v0.3.0
[0.2.0]: https://github.com/DermotOBrien-EC/opendata4all-toolkit/compare/09ef021...d52892f
[0.1.0]: https://github.com/DermotOBrien-EC/opendata4all-toolkit/commits/b662b40
