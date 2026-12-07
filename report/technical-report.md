---
title: "opendata4all v0.3.0 — Technical Report"
subtitle: "Architecture, implementation, data handling, sharing, and permissions"
date: "2026-07-06"
author: "opendata4all maintainers"
toc: true
toc-depth: 3
numbersections: true
colorlinks: true
geometry: margin=2.5cm
---

# Introduction

**opendata4all** (CLI name: `od4a`) is a local-first, zero-dependency Node.js
toolkit for the *voluntary donation of AI interaction data* — the prompts,
responses, and tool activity produced when a person works with an LLM product
or coding agent — for open research. This report describes, at the level of
the actual code, how the repository is organized, how every command works,
what data exists at each stage of the pipeline, **what data can leave the
donor's machine, in what form, through which mechanism, to which recipients,
and under which explicit permissions**.

It documents the repository at version **0.3.0** (git tag `v0.3.0`, commit
`201e096`). All statements are derived from the source code and its
regression suite, not from aspirational documentation.

## Design principles

The entire codebase is organized around five principles. They are not
guidelines; they are enforced by code and pinned by tests.

1. **Explicit opt-in only.** Nothing is captured, packaged, or shared without
   an explicit user command. The CLI performs no background activity, no
   telemetry, and no automatic uploads.
2. **Local-first.** Every command except one (`publish-hf`, and only after
   two explicit confirmations) operates entirely on the local filesystem and
   opens no network connection.
3. **Fail closed.** When the code cannot prove an operation is safe, it
   refuses with a specific machine-readable issue code and a nonzero exit
   status. Missing information is treated as unsafe, never as permission.
4. **Drop, don't mask.** Redaction is an *allowlist projection*: a new record
   is built containing only fields proven safe. Raw content is never
   copied-and-masked, because masking failures leak.
5. **No raw values in output.** Scanning, validation, and redaction report
   *issue codes, counts, line numbers, and hashes* — never the matched or
   offending values themselves.

## Reading guide

- Sections 2–4 explain the system: pipeline, repository, data model.
- Sections 5–6 are the reference: every command and every module.
- Sections 7–9 answer the data-governance questions directly: what data
  exists where and in what form, what can be shared with whom and how, and
  what permissions exist and how they are granted, recorded, and revoked.
- Sections 10–12 cover the safety machinery: risk detection, redaction,
  signing, and the complete fail-closed gate catalog.
- Sections 13–15 cover verification, distribution, and known limits.

# System overview

## The pipeline

A donation moves through a fixed pipeline. Each arrow is an explicit CLI
command; no stage runs implicitly.

```text
 source log (user-owned file)
   |  od4a import / import-openai-api / import-codex-hook / import-claude-code-hook
   v
 package: data/jsonl/events.jsonl          (canonical raw events, local review tier)
   |  od4a scan / preview / report / validate-package / validate-events
   v
 risk-reviewed package                     (deterministic findings, no raw echo)
   |  od4a redact <src> <out>
   v
 redacted package                          (allowlist projection, derived facts only)
   |  od4a manifest / dataset-card / derive-tables
   v
 manifested package                        (checksummed inventory, local_review tier)
   |  manual, reviewed promotion edit of metadata/manifest.json
   v
 promoted package                          (public_release / controlled_research / …)
   |  od4a consent-draft → od4a activate-consent
   v
 consented package                         (active receipt bound to manifest hash)
   |  od4a keygen (once) → od4a sign
   v
 signed package                            (ed25519 signature over manifest + receipts + reports)
   |  od4a hf-sample (local rehearsal) → od4a publish-hf --repo … --yes
   v
 public Hugging Face dataset               (the only exit from the machine)
```

Two properties of this pipeline matter more than any single stage:

- **Every stage before the last is local.** The only command that opens a
  network connection is `publish-hf`, and only after all gates pass, a token
  is supplied via environment variable, and `--yes` is given.
- **The gates re-derive everything.** The publish gates do not trust the
  manifest, the receipts, or the signature individually; they re-hash files,
  re-sweep directories, and re-verify cryptography at publish time, so stale
  or tampered metadata cannot authorize a release.

## One package per source

A *package* is a directory with a fixed layout (created by `od4a init`):

```text
od4a-package/
  data/jsonl/events.jsonl     canonical append-only event log (one JSON object per line)
  data/tables/                optional derived, raw-text-free analytics tables
  metadata/manifest.json      checksummed inventory and release metadata
  metadata/dataset-card.md    generated human-readable card (no raw text)
  receipts/*.json             consent receipts (draft / active / withdrawn …)
  reports/redaction-report.json
  signatures/manifest.sig.json
```

Each package holds exactly one imported source. Every importer refuses to
overwrite an existing non-empty `events.jsonl`
(`assertCanonicalJsonlWritable`), so merging sources requires deliberate,
separate packages — an anti-data-loss and provenance-clarity decision.

# Repository layout and toolchain

## Directory map

| Path | Contents |
|---|---|
| `bin/od4a.mjs` | CLI entry point: argument dispatch, help text, exit-code mapping. No business logic. |
| `lib/` | The implementation, as ten dependency-free ES modules (detailed in §6). |
| `schemas/` | Five JSON Schema (draft 2020-12) definitions: interaction event, consent receipt, redaction report, package manifest, package signature. |
| `scripts/` | Seven repository check scripts run by `npm run validate` and CI (§13). |
| `examples/` | Synthetic fixture packages (four release tiers), adapter fixtures, and redaction canaries. **No real donated data.** |
| `docs/` | Architecture, CLI, privacy, consent, adapter, signing, package-spec, validation, roadmap, and policy-template documentation. |
| `.github/workflows/ci.yml` | CI: syntax-checks every `.mjs` file, then runs the full validation suite. |

## Toolchain policy

- **Runtime:** Node.js >= 20 (`engines.node`), ES modules only.
- **Zero dependencies:** `package.json` has no dependency sections, and
  `scripts/check-repo-policy.mjs` *asserts* they are absent or empty. Only
  `node:` built-ins are used (`node:crypto` for all hashing and signing).
- **No install step in CI:** the policy script rejects `npm install`,
  `npm ci`, dependency caching, and equivalents in the CI workflow. What you
  clone is exactly what runs.

# The canonical data model

All five artifact kinds are JSON with a top-level `schema_version` field,
currently `"0.1.0"` everywhere (asserted repo-wide by
`scripts/check-schema-versions.mjs`). All schemas set
`additionalProperties: false` at the root: unknown fields are schema
violations, not extensions.

## Interaction event (`schemas/interaction-event.schema.json`)

One line of `data/jsonl/events.jsonl`. Required fields: `schema_version`,
`event_id`, `event_type`, `event_time`, `source`, `conversation_id`,
`sequence`, `actor`, `consent`, `risk`, `provenance`, `data`. Optional:
`observed_time`, `trace`, `turn_id`, `redactions`, `extensions`.

| Block | Content | Notes |
|---|---|---|
| `event_id` | unique ID | adapters derive it from a hash of line number, sequence, raw-line hash, hook name, and normalized data — so duplicate source lines still yield unique IDs. |
| `event_type` | registry value | only `org.opendata4all.message.created` and `org.opendata4all.tool.invoked` exist (`lib/events.mjs`). |
| `event_time` | strict ISO timestamp | **never fabricated**; see §6.1. |
| `source` | harness, adapter name/version, capture method | capture methods are an enum (`documented_hook`, `manual_import`, …) — "scraped" is not a value. |
| `actor` | `type` + `role` | `user`, `assistant`, `tool`, `system`, `reviewer`, `adapter`. Harness notifications map to `system`, never `user`. |
| `consent` | `status`, `scope[]`, `receipt_id` | per-event consent state; `granted` events must reference a package receipt (asserted for examples). |
| `risk` | `severity`, `labels[]`, `score` | severities `none`–`blocked`; labels come from the detector registry (§10). |
| `provenance` | `raw_source_hash`, `normalization_run_id`, `trust_level` | every adapter event carries a `sha256:` hash of its exact source line. |
| `data` | `kind`, `parts[]`, optional `command`, `content_release_level`, … | the payload. `content_release_level` is one of {`raw_local_review`, `redacted_text`, `public_safe_redacted`, `controlled_research_summary`}. |

Two validators enforce this envelope, deliberately hand-rolled so the toolkit
stays dependency-free: `lib/event-validation.mjs` (command
`od4a validate-events`, mirrors the schema for raw and projected events) and
the stricter projection verifier inside `lib/redact.mjs` (§10.2).

## Consent receipt (`schemas/consent-receipt.schema.json`)

The machine-readable record of a donor's decision. Key fields:

- Identity/administrative: `receipt_id`, `created_at`, `notice_version`,
  `controller` (name + contact).
- Scope: `source_scope` (sources, adapters with name+version, project scope,
  `time_scope` with mode `one_time` / `fixed_range` / `rolling_with_expiry`),
  `data_classes`, `purposes`, `recipient_classes`, `release_tier`,
  `redaction_policy_version`, `retention` (class + expiry).
- Binding: `package_manifest_hash` — the sha256 of the **exact bytes** of
  `metadata/manifest.json`. Required for every non-draft status; `one_time`
  scope requires it even as a draft field.
- Lifecycle: `status` is one of {`draft`, `active`, `withdrawn`, `deleted`,
  `expired`, `superseded`}; `withdrawal` (method plus, for active receipts, a
  mandatory actionable `url` and/or `email`); terminal statuses require a
  structured `tombstone` (created_at, previous_status, reason_class) and no
  free-text reason — so withdrawal records cannot leak sensitive
  explanations.

## Redaction report (`schemas/redaction-report.schema.json`)

Produced by `od4a report` (scan summary) and `od4a redact` (projection
summary). Contains `input_hash`/`output_hash` (sha256 of the event files),
a `summary` (risk score, blocked/redacted/suppressed counts,
`review_required`), grouped `findings` (class, action, count — no values),
optional `suppressions`, and a `decision` that is one of {`publishable`,
`review_required`, `controlled_only`, `blocked`}.

## Package manifest (`schemas/package-manifest.schema.json`)

The inventory and release contract, written by `od4a manifest`:
`package_id`, `version`, `release_tier`, `publisher`, `license`,
`source_adapters` (derived from the events), `files[]` (path, media type,
**sha256, byte count, row count**, `contains_raw_data` flag),
`consent_receipts[]` and `redaction_reports[]` (paths), and a `validation`
block. The schema requires that distributable tiers reject raw-data files
and require consent receipts and redaction reports. **The CLI always writes
`release_tier: "local_review"` with placeholder publisher fields** —
promotion to a distributable tier is a deliberate manual edit (§9.3).

## Package signature (`schemas/package-signature.schema.json`)

An ed25519 signature envelope (§11): `algorithm` pinned to `ed25519`,
embedded SPKI `public_key` PEM, base64 `signature`, and a signed `payload`
carrying `kind` (domain separator `od4a-package-signature`),
`manifest_sha256`, per-file sha256 entries for **every consent receipt and
redaction report the manifest lists**, `signed_at`, and a human-readable
`consent_affirmation` sentence.

# Command-line interface

`bin/od4a.mjs` is a thin dispatcher: it parses `process.argv`, calls one
`lib/` function, and maps the library's `CliExit` exceptions to stderr
messages and exit codes. Commands, grouped by lifecycle stage:

| Stage | Commands |
|---|---|
| Scaffold | `init` |
| Import | `import`, `import-openai-api`, `import-codex-hook`, `import-claude-code-hook`, `export` |
| Risk review | `scan`, `preview`, `report`, `validate-package`, `validate-events` |
| Redact | `redact <src> <out>` |
| Package metadata | `manifest`, `dataset-card`, `derive-tables`, `inspect` |
| Consent | `consent-draft`, `validate-consent`, `activate-consent`, `withdraw-consent` |
| Signing | `keygen`, `sign`, `verify-signature` |
| Publish | `hf-sample`, `publish-hf` |
| Repository checks | `validate`, `validate-schemas`, `validate-versions`, `validate-examples`, `validate-secrets`, `validate-policy`, `validate-templates` |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | Usage errors, unreadable/invalid inputs, and all fail-closed refusals (overwrite protection, gate failures, consent/signature failures). |
| `2` | `scan` / `validate-package`: unresolved **high**-severity findings block export. |
| `3` | `redact`: one or more records were suppressed as unverifiable; inspect the redaction report. |

The repository-check commands (`validate*`) run the `scripts/` suite from
the CLI's installation root. In an npm installation those scripts are not
shipped; the CLI detects this and prints a clear "clone the repository"
message instead of a module-resolution error.

# Module-by-module implementation guide

The library is ten ES modules. Import direction is strictly downward
(`bin` → feature modules → `util`/`events`); there are no cycles.

## `lib/util.mjs` — primitives everything relies on

- **`CliExit`** — the only sanctioned failure channel. Library code never
  calls `process.exit()`; it throws `CliExit(exitCode, messages[])`, and the
  dispatcher prints and exits. This keeps failure behavior testable.
- **Hashing** — `sha256Hex()` returns `sha256:<64 hex>`; used for file
  hashes, event provenance, salted ID projection, and key fingerprints.
- **Strict timestamps** — `isStrictIsoTimestamp()` accepts only
  `YYYY-MM-DDTHH:MM:SS(.fff)?(Z|±HH:MM)` with **uppercase T/Z, an explicit
  timezone, and real calendar components** (it rejects `2026-02-30`, which
  JavaScript's `Date.parse` would silently roll into March). It is shared by
  the event validator, the redaction verifier, and timestamp normalization,
  so all three agree byte-for-byte. `normalizeTimestamp()` additionally
  accepts numeric epochs, but **only inside the non-overlapping 2000–2100
  windows** for seconds and milliseconds respectively; any other number is
  ambiguous and returns `null` (which the adapters turn into a fail-closed
  import error). od4a never guesses a time and never stamps the wall clock.
- **Path safety** — `resolvePackageFile()` rejects absolute paths, `..`
  escapes, and NUL bytes for every manifest-referenced path, so a malicious
  or corrupted manifest cannot read or copy files outside the package.
  `isSameOrNestedPath()` backs the nesting refusals (redact output inside
  source, signing keys inside packages).

## `lib/events.mjs` — the vocabulary

A leaf module of frozen registries: the two event types and the allowed
enum values for harnesses, adapter names, capture methods, actor types and
roles, consent statuses and scopes, risk severities, trust levels,
redaction actions, part types, and the eight allowlisted public tool names.
The redaction verifier accepts **only** these vocabularies; free-form
envelope strings do not survive projection.

## `lib/adapters.mjs` — importers

Four importers normalize user-owned log files into canonical events. Shared
guarantees: refusal to overwrite existing canonical JSONL; per-line
`raw_source_hash` provenance; fail-closed timestamps ("`od4a` does not
fabricate event times" — a record without a parseable timestamp fails the
import with its line number); and strict field allowlists.

- **`import`** — plain JSONL copy with per-line JSON validation.
- **`import-openai-api`** — application-side OpenAI API logs. Normalizes
  `messages[]`, `input`, `prompt`, `output`, `output_text` into message
  events. Reads no credentials, calls no OpenAI service.
- **`import-codex-hook` / `import-claude-code-hook`** — one shared
  implementation parameterized by descriptor. Supported inputs are the
  *documented* hook payload shapes:
  - Prompt/message records (`prompt`, `input`, `message`, `response`,
    `output`) become message events.
  - Tool records become tool events carrying **only**: tool name, the
    scoped command string (`tool_input.command` for Claude Code's Bash),
    optional `decision` and `exit_code`.
  - Codex's real `notify` interface (`agent-turn-complete` payloads with
    kebab-case `thread-id`, `turn-id`, `input-messages`,
    `last-assistant-message`, verified against the Codex source) maps to one
    message event per carried message.
  - Harness `Notification` records import as **system**-actor events — the
    text is harness UI copy, not donor speech.
  - Records with no importable content (e.g. a `Stop` payload) fail the
    entire import with the line number, rather than being skipped silently.

  **Dropped by the allowlist, with regression tests asserting they never
  appear in output:** environment variables, working directories
  (`cwd`), transcript paths, client identifiers, `prompt_id`, tool
  arguments other than the command string (file paths, `old_string` /
  `new_string` edit contents), and the entire `tool_response`.

  Raw hook payloads carry no timestamp; the user's logging wrapper must add
  one, or the import fails closed.

## `lib/scan.mjs` — deterministic risk detection

`analyzePackage()` walks every string value in every event (recursively via
`collectStringValues`) against the detector registry (§10.1). Findings are
deduplicated per (label, line) and reported as *label, severity, line
number* — never the matched text. `scan` exits `2` if any high-severity
finding exists; `report` writes a grouped redaction report with decision
`blocked` / `review_required` / `publishable`; `preview` summarizes the
same analysis; `validate-package` is the fail-closed variant used as a
local gate.

## `lib/redact.mjs` — the allowlist projector

`od4a redact <src> <out>` builds a **new** package; it never mutates the
source. Refusals first: the output directory must be empty or missing, and
must not be inside the source package. Then for every source event:

1. **Project** (`projectEventEnvelope`): copy only allowlisted envelope
   fields. Direct IDs (`event_id`, `conversation_id`, `turn_id`,
   `actor.pseudonymous_id`, `consent.receipt_id`) are replaced by
   **per-run salted hashes** (32 random bytes via `randomBytes`; the salt
   is never written to the output, so hashes cannot be linked across runs
   or brute-forced back to short IDs). `data` is rebuilt from **derived
   facts only**: part counts, per-part character/word counts, `has_text`
   booleans, allowlisted tool names, and a `command_present` boolean. Raw
   text, `extensions`, unknown keys, input `redactions[]` annotations,
   harness/adapter versions, and consent policy versions are dropped.
2. **Verify** (`verifyProjectedRecord`): an independent checker must accept
   the projected record before it is marked
   `content_release_level: "public_safe_redacted"` and
   `raw_data_capable: false`. The verifier enforces: exact key allowlists
   at every level; hashed-ID shape for all IDs; strict timestamps; enum
   membership for every envelope string; a 120-char safe-token pattern for
   free strings; **Unicode canonicalization** (NFKC, zero-width and
   direction-control stripping, Greek/Cyrillic confusable folding) so
   homoglyph text cannot smuggle content past the detectors; re-running
   **all risk detectors** on every string in both raw and normalized form;
   rejection of hex/base64-looking payloads >= 32 chars; and bounded
   numerics (e.g. `sequence` <= 1,000,000 so numbers cannot become a covert
   channel).
3. **Suppress on doubt**: any record failing verification is dropped and
   itemized in the redaction report (salted-hash event ID + reason + issue
   vector); the command exits `3`. Suppression is lossy by design — the
   alternative is leaking.

The output package's redaction report records input/output hashes, the
suppression list, and decision `publishable` only when at least one record
survived and none were blocked.

## `lib/package.mjs` — manifests, cards, tables

- `buildPackageManifest()` re-reads the canonical JSONL, re-hashes it,
  counts rows, infers `source_adapters` from event metadata, sweeps
  `receipts/` and `reports/` for top-level `.json` listings, embeds the
  scan verdict, and marks `contains_raw_data` from per-event declarations
  (a file is only "not raw" if **every** event declares
  `raw_data_capable: false` + `public_safe_redacted`). Always writes
  `local_review` tier with TODO publisher placeholders.
- `writeDatasetCard()` renders a Markdown card from the manifest —
  metadata, checksums, adapter and consent/report listings — with a
  release-status line that is explicit about *not* being publication
  approval. No raw event text can reach the card (it reads only the
  manifest).
- `writeDerivedTables()` emits an analytics-friendly JSONL table plus a
  column schema, from envelope metadata and text statistics only
  (`raw_data_included: false`; the command text itself is reduced to
  `has_tool_command`). Refuses to overwrite the canonical JSONL.
- `readPackageManifest()` returns the parsed manifest **and the sha256 of
  its exact bytes** — the `manifestHash` that consent receipts and
  signatures bind to.

## `lib/consent.mjs` — the consent lifecycle

- `consent-draft` writes a receipt template pre-filled from the manifest
  (adapters, tier-appropriate recipient classes, current `manifestHash`)
  with `status: "draft"` and TODO controller/withdrawal fields. A draft is
  *not* consent.
- `activate-consent` is the affirmative act (§9.2): draft → active, in
  place, re-bound to the current manifest bytes, with a mandatory
  actionable withdrawal path.
- `validate-consent` re-checks any receipt against the schema rules and,
  given a package, against its exact manifest hash.
- `withdraw-consent` writes a `withdrawn` receipt with a structured
  tombstone. It refuses to write the record outside the source receipt's
  `receipts/` directory (realpath-aware), because the publish gates only
  sweep `receipts/` — a withdrawal the gates cannot see would be a silent
  no-op.
- `consentReceiptDirectoryIssues()` is the gate-side sweep: it walks
  `receipts/` **recursively**, treats every regular file except `.gitkeep`
  as a receipt regardless of name or extension, flags symlinks and special
  entries, and blocks on: any terminal/tombstoned receipt at any depth,
  any unreadable or unparseable file, and any non-draft receipt the
  manifest does not list. A stale manifest therefore cannot hide a
  withdrawal.

## `lib/sign.mjs` — signing and verification

Detailed in §11. ed25519 via `node:crypto`; keygen/sign/verify commands;
the fail-closed signature sweep used by the publish gates.

## `lib/hf.mjs` — the only door to the network

- `writeHfSample()` — a **local** rehearsal: runs the full public-release
  gate (§12), then materializes the exact would-be-published file set into
  an empty local directory with a generated Hugging Face `README.md`
  dataset card. No network.
- `publishHf()` — the real thing; see §8.2 for the exact mechanics.

## `lib/event-validation.mjs` — envelope validation

`od4a validate-events` validates every canonical event against a
hand-rolled mirror of the interaction-event schema (both raw local-review
events and redacted projections), plus duplicate-`event_id` detection.
Output is limited to record numbers, key paths, and issue codes — donated
values are never echoed.

# Data inventory: what exists, where, in what form

This section catalogs every artifact the toolkit creates and its
sensitivity. "Raw" means verbatim donor content.

| Artifact | Contains raw donor content? | Details |
|---|---|---|
| Source logs (user-supplied) | **Yes** | Pre-existing user files; od4a only reads them. |
| `data/jsonl/events.jsonl` (imported package) | **Yes** | Prompts, assistant text, scoped tool commands — in plaintext, `content_release_level: "raw_local_review"`. Adapter allowlists have already dropped env vars, cwd, transcript paths, tool arguments/responses. **Stored unencrypted on local disk** (§15). |
| `events.jsonl` (redacted package) | **No** | Derived facts only: hashed IDs, enums, counts, booleans. Verified record-by-record; unverifiable records suppressed. |
| `data/tables/*` | **No** | Envelope metadata + text statistics; `raw_data_included: false`. |
| `metadata/manifest.json` | **No** | Paths, hashes, counts, tier, publisher/license metadata. |
| `metadata/dataset-card.md` | **No** | Rendered from the manifest only. |
| `receipts/*.json` | No donor *content*; contains **controller/steward name and contact** and, if the donor chooses, a withdrawal email — deliberate, visible administrative PII. Tombstones use enum reason classes, never free text. |
| `reports/redaction-report.json` | **No** | Hashes, counts, issue codes, decisions. |
| `signatures/manifest.sig.json` | **No** | Public key, hashes, timestamps, affirmation sentence. |
| CLI stdout/stderr | **No matched values** | Scan/preview/validate/redact print labels, counts, line numbers, issue codes, hashes; regression tests assert canary values never appear in any output. |
| Signing private key | n/a (secret material) | PEM, mode 600, refused inside packages; never written into any package or output. |
| HF token | n/a (secret material) | Read from environment only; never persisted; git credential helper disabled during publish. |

# Data sharing: what leaves the machine, how, with whom

## Network surface: exhaustive

The following is the **complete** list of network operations in the
codebase. Every other command — including `hf-sample` and
`publish-hf --dry-run` — performs zero network I/O.

`od4a publish-hf <pkg> --repo <namespace/dataset> --yes` (and only it), in
order:

1. `POST https://huggingface.co/api/repos/create` — create (or 409 on
   existing) the **public** dataset repo. Preceded by
   `GET https://huggingface.co/api/whoami-v2` to decide whether the
   namespace is the user or an organization.
2. `GET https://huggingface.co/api/datasets/<repo>` — verify the repo is
   fully public; the publish **refuses** private or gated repos ("publish-hf
   only supports public Hugging Face dataset uploads"; `--private` is a
   hard error).
3. `git clone` / `git add` / `git commit` / `git push` against
   `https://huggingface.co/datasets/<repo>` in a temporary directory,
   authenticated via a generated `GIT_ASKPASS` script that feeds the token;
   `credential.helper` is explicitly disabled so the token is never stored,
   and `GIT_TERMINAL_PROMPT=0` prevents interactive credential capture.
   Before writing anything, `assertNoUnexpectedHfFiles` lists the remote's
   tracked files and **refuses to publish into a repo containing anything
   outside the expected OD4A set** — publishing cannot silently coexist
   with (or leak alongside) unrelated content.
4. The commit is authored as `opendata4all publisher
   <opendata4all@example.invalid>` — no local git identity leaks.

All HTTP calls carry only the `Authorization: Bearer <token>` header and
documented API bodies; nothing about the local machine is transmitted.

## What exactly is uploaded

The uploaded file set is computed, not configured — the union of:

- `metadata/manifest.json`
- every `manifest.files[].path` (in practice `data/jsonl/events.jsonl` of a
  **redacted** package — the gates make a raw file unpublishable),
- every listed consent receipt and redaction report,
- every signature file in `signatures/`,
- a generated `README.md` dataset card (front-matter license/tags/size and
  metadata tables; no raw text).

Every path passes `resolvePackageFile` (no traversal), and `hf-sample`
materializes byte-identical copies locally first so the user can inspect
the *exact* publication set before any upload.

## With whom, under what terms

- **Recipient:** the general public — a public Hugging Face dataset is
  world-readable. This is the only sharing mechanism the code implements.
- **License:** whatever `manifest.license.id` declares (the example
  packages use CDLA-Permissive-2.0); it is propagated into the HF card.
  `NOASSERTION` maps to HF's `other`.
- **Controlled tiers are not uploadable.** `controlled_research` and
  `reproducibility_snapshot` packages **fail the publish gates** — the CLI
  has no controlled-sharing transport. Controlled access is a human
  governance process documented by the checked-in policy templates
  (`docs/controlled-access-policy-template.md`,
  `docs/data-use-agreement-template.md`: data-access committees, named
  recipients, no-reidentification and no-redistribution clauses, breach and
  deletion obligations).
- **Published copies may not be recallable.** Withdrawal stops future
  publishing from the package (the receipts sweep) but the consent model
  documentation is explicit that already-distributed public copies may
  persist; notifying recipients remains a manual obligation.

## What can never be shared through the tooling

- Raw-tier packages (`contains_raw_data` != false on any file blocks
  publishing, as does `release_tier` != `public_release`).
- Anything without an active, manifest-hash-bound consent receipt, a
  publishable redaction report, and a valid signature.
- Signing private keys and HF tokens (never enter packages; keygen and
  sign refuse package-resident keys; the secret scan and detector suite
  provide defense in depth).
- Unlisted files: the upload set is an allowlist; stray files in the
  package are simply not part of it, and stray files in the *remote* repo
  abort the publish.

# Permissions: what is granted, by whom, how it is recorded and revoked

Three distinct permission systems interlock:

## Machine-level permissions (user → tool)

The CLI holds no standing permissions. Each capability is granted
per-invocation and expires with the process:

| Capability | How granted | Scope |
|---|---|---|
| Read a source log | positional path argument | that file, read-only |
| Write a package | positional directory argument | refuses non-empty targets on `init`/`redact`/`hf-sample`; refuses overwriting canonical events |
| Publish | `--repo` **and** `--yes` **and** `HF_TOKEN`/`HUGGINGFACE_TOKEN` in the environment | one repo, one branch, one command. `--dry-run` and missing `--yes` stop before any upload; a missing token stops before any credentialed call |
| Sign | `--key <path>` to a private key outside the package | one signature file |

## Donor consent (donor → publisher/steward)

Consent is a recorded artifact with a full lifecycle, not a checkbox:

1. **Draft** (`consent-draft`): machine-generated proposal bound to the
   current manifest hash; explicitly not consent.
2. **Activation** (`activate-consent`): the affirmative act. Requirements
   enforced in code: the receipt must currently be a draft (no silent
   re-activation); its `release_tier` must match the manifest (scope cannot
   drift during activation — a mismatch demands a regenerated draft); an
   actionable withdrawal path (`--withdrawal-url` / `--withdrawal-email`)
   must be provided; the result must pass full receipt validation; and
   `package_manifest_hash` is re-bound to the exact current manifest bytes,
   so the donor affirms a *specific, inspectable* package state. What is
   consented to is enumerated in the receipt: data classes, purposes,
   recipient classes, release tier, retention, time scope.
3. **Verification at every use:** the publish gates re-check that each
   listed receipt is `active`, tier-matched, and hash-bound to the manifest
   being published — a receipt for last week's package does not authorize
   today's.
4. **Withdrawal** (`withdraw-consent`): writes a tombstoned `withdrawn`
   receipt that the recursive receipts sweep will find at any depth and
   under any file name, permanently blocking `hf-sample`/`publish-hf` for
   that package (even after re-signing). The writer refuses output paths
   the sweep cannot see. Validation is not legal advice: the docs are
   explicit that the tool checks structure and binding, not legal validity.

## Cryptographic affirmation (signer → verifiers)

The signature (§11) is the recorded permission-to-release evidence: by
signing, the keyholder affirms the exact manifest, receipt, and report
bytes. Any post-signing edit — including a quiet change to a consent
receipt's purposes — invalidates it. Verifiers grant trust explicitly:
by verifying against the embedded key (integrity only), a pinned PEM
(`--key`), or a pinned fingerprint allowlist (`--trusted-keys`).

# Risk detection and redaction

## The detector registry

`lib/scan.mjs` defines the deterministic detectors. High severity blocks
export (`scan`/`validate-package` exit `2`); medium severity demands review
(`decision: review_required`) but does not block local work.

| Label | Severity | Matches |
|---|---|---|
| `secret.private_key` | high | PEM `-----BEGIN … PRIVATE KEY-----` blocks |
| `secret.openai_api_key` | high | `sk-` + 32+ token chars |
| `secret.aws_access_key` | high | `AKIA`/`ASIA` + 16 uppercase/digit |
| `secret.github_token` | high | `gh[pousr]_` tokens |
| `secret.github_fine_grained_token` | high | `github_pat_…` |
| `secret.jwt` | high | three dot-separated base64url segments starting `eyJ` |
| `secret.slack_token` | high | `xox[abopsr]-…` |
| `secret.stripe_key` | high | `sk_`/`rk_` live/test keys (publishable `pk_` excluded) |
| `secret.gcp_api_key` | high | `AIza` + 35 base64url chars |
| `secret.azure_storage_key` | high | `AccountKey=` + >=60 base64 chars |
| `secret.env_assignment` | medium | `NAME_TOKEN/SECRET/PASSWORD/API_KEY = value` |
| `personal.email` | medium | email addresses |
| `personal.ip_address` | medium | dotted-quad IPv4 |
| `personal.phone_number` | medium | separator-formatted or +CC phone numbers (deliberately conservative: bare digit runs, timestamps, hashes, versions do not match) |
| `private.full_url` | medium | http(s) URLs |
| `private.local_file_path` | medium | `/Users/…`, `/home/…`, `C:\Users\…` |

Every detector has a **synthetic canary fixture** in
`examples/redaction-canaries/`, and the regression suite drives each canary
through import → scan → preview → validate-package → manifest asserting the
right label, the right exit code, and — critically — that the canary value
itself never appears in any output. The same detector list is re-used by
the redaction verifier (on normalized text, defeating homoglyphs) and, with
exact-match allowlists for the canaries, by the repository's own secret
scan.

## Redaction guarantees and limits

What `od4a redact` guarantees (enforced, per record, by the independent
verifier): no raw text, no unknown keys, no free-form envelope strings, no
detector hits (raw or Unicode-normalized), no encoded-payload-shaped
strings, no linkable IDs (fresh salt per run), bounded numerics. What it
does **not** claim: anonymity. The documentation requires that redacted
data not be described as anonymous without a separate anonymization
assessment, and the manifest/dataset-card wording preserves that framing.

# Signing and trust

## Mechanism

- `od4a keygen <path>` — ed25519 keypair via `node:crypto`
  (`generateKeyPairSync`); PKCS#8 private PEM written mode 600, SPKI public
  PEM at `<path>.pub`. Refuses to overwrite key files and refuses paths
  inside any package directory (walks ancestors looking for package
  markers) — keys must not live where they can be exported or published.
- `od4a sign <pkg> --key <private.pem>` — builds the payload: manifest
  hash, `{path, sha256}` for every listed consent receipt and redaction
  report, `signed_at`, and the consent-affirmation sentence; signs
  `JSON.stringify(payload)` (byte-stable across parse/serialize round
  trips); writes `signatures/manifest.sig.json` with the embedded public
  key. Refuses private keys stored inside the package. Re-signing after
  any covered change is the intended workflow.
- `od4a verify-signature [pkg] [--key pub.pem] [--trusted-keys file]` —
  re-runs exactly the gate checks and prints signer fingerprint
  (`sha256:` of the SPKI DER), signing time, and affirmation counts.

## Why receipt bytes are signed

Receipts bind to the manifest hash, but the manifest lists receipt *paths*,
not receipt hashes. Signing only the manifest would leave receipt *content*
mutable after signing (scope widened, purposes changed) without invalidating
anything. Including per-receipt hashes makes the signature **consent
affirmation evidence**: it proves exactly which receipt contents the signer
saw. The regression suite pins this with a live scenario: editing a receipt
after signing fails the gates with
`package_signature_receipt_hash_mismatch` even though the manifest is
untouched.

## Trust model — what a signature does and does not prove

- **Proves:** integrity (nothing in the signed set changed since signing)
  and affirmation (the keyholder endorsed this exact release evidence).
- **Does not prove:** identity. Any keypair can sign. When identity
  matters, verifiers pin the signer out-of-band: `--key` (exact PEM) or
  `--trusted-keys` (a file of `sha256:<hex>` fingerprints, one per line,
  `#` comments allowed; malformed or empty pin files fail closed;
  untrusted signers yield `package_signature_key_not_trusted`).
- A hosted key registry is documented future work and is required before
  any *hosted* distribution of donated packages.
- The signature is the *last* gate, not a shortcut: redaction, risk
  scanning, and consent checks run independently of it.

# The fail-closed gate catalog

`hf-sample` and `publish-hf` share one gate, `validateHfSamplePackage()`.
Every issue below independently blocks with exit 1; all issues found are
reported together as codes (never values).

**Manifest and files:** `release_tier_must_be_public_release`,
`manifest_validation_must_be_passed`, `manifest_files_required`,
`hf_jsonl_data_file_required`, `contains_raw_data_false_required:<path>`,
`file_sha256_mismatch:<path>`, `file_byte_count_mismatch:<path>`,
`file_row_count_mismatch:<path>`, `manifest_file_read_failed:<path>`,
path-safety failures (`…_path_invalid`, `…_path_outside_package`).

**Consent:** `consent_receipts_required`,
`consent_receipt_not_active:<path>`,
`consent_receipt_release_tier_mismatch:<path>`,
`consent_receipt_manifest_hash_mismatch:<path>`, plus the recursive sweep:
`terminal_consent_receipt_present:<path>`,
`consent_receipt_not_in_manifest:<path>`,
`consent_receipt_read_failed:<path>`,
`consent_receipt_json_invalid:<path>`,
`consent_receipt_object_required:<path>`,
`consent_receipt_unexpected_entry:<path>` (symlinks/special files).

**Redaction reports:** `redaction_reports_required`,
`redaction_report_not_publishable:<path>`,
`redaction_report_blocked_findings:<path>`,
`redaction_report_review_required:<path>`,
`redaction_report_suppressed_records:<path>`,
`redaction_report_output_hash_mismatch:<path>` (the report must hash-match
a listed file — a report for different bytes proves nothing).

**Signatures:** `package_signature_required`,
`package_signature_malformed:<path>`,
`package_signature_public_key_invalid:<path>`,
`package_signature_invalid:<path>`,
`package_signature_manifest_hash_mismatch:<path>`,
`package_signature_receipt_set_mismatch:<path>`,
`package_signature_receipt_hash_mismatch:<path>`,
`package_signature_report_set_mismatch:<path>`,
`package_signature_report_hash_mismatch:<path>`,
`package_signature_unexpected_entry:<path>`, and (verify-time pinning)
`package_signature_key_mismatch:<path>`,
`package_signature_key_not_trusted:<path>`.

**Publish-specific:** refusal without `--yes`; refusal without a token;
refusal of non-public/gated repos; refusal of remote repos with unexpected
tracked files; `--private` is a hard error.

Beyond the publish gate, the same fail-closed philosophy appears at every
boundary: import overwrite protection; empty-directory requirements
(`init`, `redact`, `hf-sample`); nested-output refusal (`redact`);
timestamp refusals (all adapters); withdrawal-location refusal
(`withdraw-consent`); key-location refusals (`keygen`, `sign`);
non-draft/tier-drift refusals (`activate-consent`); and the repository's
own check scripts (§13), which fail the build rather than warn.

# Validation, testing, and CI

`npm run validate` runs seven scripts; CI (GitHub Actions, Node 20, no
dependency install) syntax-checks every `.mjs` file and then runs the same
suite. All seven must pass for a green build:

| Script | Asserts |
|---|---|
| `check-schemas.mjs` | The five schemas are draft 2020-12, closed objects, version-pinned, and carry the load-bearing constraints (e.g. non-draft consent requires a withdrawal path; distributable manifests reject raw files; signature payload requires the hashes and affirmation). |
| `check-schema-versions.mjs` | Every schema, example manifest, receipt, report, signature, and event row declares `schema_version: "0.1.0"`. |
| `check-examples.mjs` | The four example packages are internally consistent: file hashes/bytes/rows match, receipts are active and hash-bound, adapters agree across events/receipts/manifest, README safety wording present, and **public_release examples carry a verifying signature** whose receipt/report hashes match. |
| `check-repo-secrets.mjs` | No secret-shaped strings anywhere in the repository, with an exact-match allowlist for the synthetic canaries (each allowlist entry must also be observed, so dead entries fail). |
| `check-repo-policy.mjs` | Zero dependencies; the publishable `package.json` invariants (exact `files` allowlist, `od4a` bin entry, Apache-2.0, repository field, no `private` flag); CI performs no installs or caching. |
| `check-cli.mjs` | ~2,600 lines of end-to-end regression: every command exercised through real subprocess runs in temp directories — adapters (including real hook payload shapes), canaries, redaction goldens, consent lifecycle, signing and tamper scenarios, publish gates, and the fail-closed refusals. It also copies the whole repo to a temp dir, breaks a fixture, and asserts `od4a validate` propagates the failure. |
| `check-policy-templates.mjs` | The controlled-access and data-use templates keep their required governance clauses. |

`od4a validate` runs the first six of these from the CLI (the CLI suite
would recurse); it requires the git checkout and says so when run from an
npm installation.

# Distribution

Two supported channels:

- **npm** (`npm install -g opendata4all`, package `opendata4all@0.3.0`):
  ships exactly `bin/`, `lib/`, `schemas/`, `docs/`, `NOTICE` (31 files,
  ~64 kB) plus README/LICENSE. **Deliberately excluded:** `examples/` —
  the redaction canaries are engineered to match real secret patterns and
  would trigger consumers' security scanners inside `node_modules` — and
  `scripts/` (repository checks that require the checkout). The policy
  script pins this allowlist exactly.
- **git checkout** (`github.com/DermotOBrien-EC/opendata4all-toolkit`): everything,
  including examples, canaries, check scripts, and CI. Required for
  development and for running `od4a validate`.

The npm tarball was verified before release by installing it into a clean
prefix and running the complete donor flow (keygen → consent-draft →
activate-consent → sign → verify-signature → hf-sample) with the installed
binary.

# Known limitations and future work

Stated plainly, because a safety tool that hides its limits is unsafe:

1. **No encryption at rest.** Raw-tier `events.jsonl` is plaintext on local
   disk. The planned architecture names local encrypted staging; it is not
   implemented. Donors should treat raw packages like any other sensitive
   local file (disk encryption, access control).
2. **Signature identity.** Signatures prove integrity and affirmation, not
   who signed; pinning is manual (`--key` / `--trusted-keys`). A key
   registry is future work, required before hosted distribution.
3. **Redacted is not anonymous.** The projection removes content and direct
   identifiers, but structural metadata (timing, counts, event shapes) may
   still be linkable in adversarial settings; an anonymization assessment
   is out of scope.
4. **Withdrawal cannot recall public copies.** The gates stop future
   publication; already-downloaded public datasets persist.
5. **Detectors are deterministic patterns.** They catch well-formed
   secrets and common PII shapes; they do not attempt semantic PII
   detection. The phone detector is deliberately conservative (misses
   unformatted numbers) to avoid false positives.
6. **Notification text imports verbatim** (as `system`-actor events).
   Harness UI copy can embed file paths; it is subject to the same scan and
   redaction as everything else, but at the raw tier it is present.
7. **No controlled-access transport.** Controlled tiers are governance
   documents plus manual process; the CLI neither uploads nor encrypts for
   them.
8. **Timestamp strictness trades convenience for provenance.** Logs whose
   wrappers don't stamp times, or use ambiguous formats, fail to import by
   design.

# Appendix A — command quick reference

```text
od4a init [package-dir]
od4a import <source-jsonl> [package-dir]
od4a import-openai-api <app-log-jsonl> [package-dir]
od4a import-codex-hook <hook-jsonl> [package-dir]
od4a import-claude-code-hook <hook-jsonl> [package-dir]
od4a export [package-dir] [output-jsonl]
od4a scan | preview | report | validate-package | validate-events [package-dir]
od4a redact <source-package-dir> <output-package-dir>
od4a manifest | dataset-card | derive-tables | inspect [package-dir]
od4a consent-draft [package-dir] [output-json]
od4a validate-consent <receipt-json> [package-dir]
od4a activate-consent <receipt-json> [package-dir] --withdrawal-url <url> | --withdrawal-email <email>
od4a withdraw-consent <receipt-json> [output-json]
od4a keygen <private-key-path>
od4a sign [package-dir] --key <private-key-path>
od4a verify-signature [package-dir] [--key <public-key-path>] [--trusted-keys <fingerprint-file>]
od4a hf-sample [package-dir] [output-dir]
od4a publish-hf [package-dir] --repo <ns/dataset> [--branch <name>] [--dry-run] [--yes]
od4a validate | validate-schemas | validate-versions | validate-examples
     | validate-secrets | validate-policy | validate-templates
```

# Appendix B — glossary

| Term | Meaning |
|---|---|
| Canonical events | The append-only `data/jsonl/events.jsonl` log, one interaction event per line. |
| Release tier | `local_review` (default; never publishable) → `public_release` / `controlled_research` / `reproducibility_snapshot` (manual promotion). |
| Manifest hash | sha256 of the exact bytes of `metadata/manifest.json`; the binding anchor for receipts and signatures. |
| Allowlist projection | Rebuilding a record from provably-safe fields only, instead of masking unsafe ones. |
| Suppression | Dropping (and itemizing) a record that could not be verified public-safe; exit code 3. |
| Terminal receipt | A consent receipt with status withdrawn/deleted/expired/superseded or a tombstone; blocks publishing wherever it sits under `receipts/`. |
| Canary | A synthetic fixture engineered to trigger a detector, proving the detector and the no-echo policy work. |
| Fingerprint | `sha256:` hash of a public key's SPKI DER encoding; the unit of signer pinning. |
