# CLI

The initial `od4a` command is intentionally narrow. It exposes the project's
local validation, packaging, consent, risk review, and first adapter surfaces.

## Commands

- `od4a validate`
- `od4a validate-schemas`
- `od4a validate-versions`
- `od4a validate-examples`
- `od4a validate-secrets`
- `od4a validate-policy`
- `od4a validate-templates`
- `od4a init [package-dir]`
- `od4a import <source-jsonl> [package-dir]`
- `od4a import-openai-api <app-log-jsonl> [package-dir]`
- `od4a import-codex-hook <hook-jsonl> [package-dir]`
- `od4a import-claude-code-hook <hook-jsonl> [package-dir]`
- `od4a export [package-dir] [output-jsonl]`
- `od4a redact <source-package-dir> <output-package-dir>`
- `od4a manifest [package-dir]`
- `od4a dataset-card [package-dir] [output-md]`
- `od4a hf-sample [package-dir] [output-dir]`
- `od4a publish-hf [package-dir] --repo <namespace/dataset> [--branch <name>] [--dry-run] [--yes]`
- `od4a derive-tables [package-dir] [output-dir]`
- `od4a scan [package-dir]`
- `od4a report [package-dir] [output-json]`
- `od4a preview [package-dir]`
- `od4a validate-package [package-dir]`
- `od4a validate-events [package-dir]`
- `od4a consent-draft [package-dir] [output-json]`
- `od4a validate-consent <receipt-json> [package-dir]`
- `od4a activate-consent <receipt-json> [package-dir] --withdrawal-url <url> | --withdrawal-email <email>`
- `od4a withdraw-consent <receipt-json> [output-json]`
- `od4a keygen <private-key-path>`
- `od4a sign [package-dir] --key <private-key-path>`
- `od4a verify-signature [package-dir] [--key <public-key-path>] [--trusted-keys <fingerprint-file>]`
- `od4a inspect [package-dir]`
- `od4a help`

## Behavior

- `validate` runs schema, schema-version, checked-in example, repository
  secret, repository policy, and template validation locally — everything
  `npm run validate` runs except the CLI regression suite, which spawns this
  CLI and would recurse.
- `validate-secrets` runs the repository secret canary scan locally.
- `validate-policy` runs repository policy validation (zero-dependency and CI
  install/caching rules) locally.
- `validate-templates` runs checked-in controlled-access policy and data-use
  agreement template validation locally.
- `init` creates a local package scaffold with package subdirectories and
  placeholder files.
- `import` validates and copies a local JSONL source file into a package data
  directory. Every import command holds one source per package: if
  `data/jsonl/events.jsonl` already contains records, the import fails instead
  of overwriting donated data. Initialize a new package per source.
- `import-openai-api` reads user-owned OpenAI API application-side JSONL logs
  and normalizes supported `messages`, `input`, `prompt`, `output`, and
  `output_text` fields into OD4A interaction events. It skips blank JSONL lines,
  rejects records without importable message text, writes local-review events,
  and does not call OpenAI services, inspect credentials, or read private app
  internals.
- Adapter imports never fabricate event times. A record without a parseable
  timestamp fails the import with the offending line number rather than being
  stamped with the wall clock, because fabricated `event_time` values would
  corrupt provenance.
- `import-codex-hook` reads user-owned Codex hook JSONL and normalizes supported
  prompt/message and tool-command records into OD4A interaction events. It also
  understands Codex's real `notify` payload shape — `agent-turn-complete`
  records with kebab-case `thread-id`, `turn-id`, `input-messages`, and
  `last-assistant-message` fields — mapping each carried message to its own
  event. It uses only allowlisted fields, drops private hook metadata such as
  environment values, working directories, client names, and transcript paths,
  writes local-review events, and does not call external services or inspect
  private Codex storage. Raw notify/hook payloads carry no timestamp; the
  logging wrapper that captures them must add one (epoch seconds or strict
  ISO) or the import fails closed.
- `import-claude-code-hook` reads user-owned Claude Code hook JSONL and
  normalizes supported prompt/message and tool-command records into OD4A
  interaction events. It uses only allowlisted fields, drops private hook
  metadata such as environment values, working directories, transcript paths,
  and tool input file paths, writes local-review events, and does not call
  external services or inspect private Claude Code storage.
- `export` copies the canonical JSONL file back out to stdout or a local file.
- `redact` creates a new local package from a source package without mutating
  the source. It refuses non-empty output directories, writes a fresh package
  scaffold, reads `data/jsonl/events.jsonl`, and emits an allowlisted projection
  only: a hashed structural envelope plus derived facts such as part counts,
  per-part character/word counts, text-presence booleans, allowlisted tool
  names, and command-presence booleans. Raw `data` and `extensions` content is
  dropped, never masked. Direct IDs such as event, conversation, turn, and actor
  pseudonymous IDs are salted per run; consent receipt IDs are salted the same
  way. Source harness/adapter names, actor roles, consent scopes, and risk
  labels must be known OD4A vocabulary values or the record is suppressed.
  Source harness kind/version, adapter version, and consent policy version are
  dropped. Input `redactions[]` annotations are also dropped instead of copied,
  because they can contain free-form donor or detector strings. The salt is not
  written to the output package. Each projected record is independently verified before
  `content_release_level: public_safe_redacted` and `raw_data_capable: false`
  are set; unbounded numeric channels such as very large `sequence` values are
  suppressed. Records that cannot be verified are suppressed, itemized in
  `reports/redaction-report.json`, and cause exit status `3`. Command output,
  reports, and generated metadata contain hashes, counts, decisions, and
  suppression reason codes, not raw matched values.
- `manifest` writes `metadata/manifest.json` for local review. It computes
  file checksums, byte counts, JSONL row counts, source adapter metadata when
  present in OD4A events, consent and redaction report references, and local
  validation status. Generated manifests default to `local_review`, mark raw
  imported canonical JSONL as containing raw data, and mark verified
  `od4a redact` outputs as `contains_raw_data: false` when every retained record
  declares `raw_data_capable: false`. They are not publication approval.
- `dataset-card` writes `metadata/dataset-card.md` from the package manifest.
  It summarizes package metadata, file checksums, source adapters, consent and
  redaction references, license/access terms, and safety notes without rendering
  raw event text. Generated cards are local metadata artifacts and are not
  publication approval.
- `hf-sample` writes a local Hugging Face dataset-style directory containing a
  generated root `README.md`, the manifest, listed JSONL data files, consent
  receipts, redaction reports, and package signatures. It refuses non-public,
  local-review, raw-data, omitted-raw-flag, stale-checksum, failed-validation,
  non-active-consent, non-publishable-redaction packages, unsigned packages,
  and redaction reports that still require review or contain suppressed
  records. Every copied file must declare `contains_raw_data: false`. In
  addition to the receipts listed in the manifest, the gate sweeps the whole
  `receipts/` tree recursively: any withdrawn, deleted, expired, superseded,
  or tombstoned receipt blocks the package at any depth and under any file
  name, as does any unreadable or unparseable file, any symlink or other
  special entry, and any non-draft receipt the manifest does not list. A
  stale manifest therefore cannot hide a withdrawal. The package signature
  must verify over the current manifest, receipt, and report bytes (see
  [Signing](signing.md)). It does not upload, publish, or contact Hugging
  Face.
- `publish-hf` publishes a public Hugging Face dataset through an explicit user
  action. It uses the same fail-closed package gates as `hf-sample`, requires a
  `public_release` package, active consent, publishable redaction reports,
  `review_required: false`, no suppressed records, current checksums, and
  `contains_raw_data: false` for every copied file. Use `--dry-run` to verify
  readiness without network access. Real uploads require
  `--yes` plus `HF_TOKEN` or `HUGGINGFACE_TOKEN` in the environment; the token is
  never written into the package, and upload Git commands disable configured
  credential helpers so the token is not persisted by Git. The command creates or opens
  `https://huggingface.co/datasets/<namespace>/<dataset>`, copies only the
  public-safe package artifacts and generated dataset card, commits them with
  git, and pushes to the selected branch. If the target dataset repo already
  contains tracked files outside the generated OD4A package set, the command
  fails instead of leaving stale or raw files public.
- `derive-tables` writes a local `data/tables/events.jsonl` derived event table
  and adjacent `events.schema.json` sidecar, or equivalent files in a
  caller-supplied output directory. The table contains stable event metadata,
  source, actor, consent, risk, data-kind, release-level, and text-count fields,
  but it does not copy raw message text or tool command strings. The sidecar
  records column names, simple types, nullability, row count, source path, and
  the raw-data exclusion flag. This is a dependency-free local projection for
  later analytics and Parquet conversion.
- `scan` checks canonical JSONL for deterministic risk patterns such as private
  keys, API tokens, JWTs, Slack tokens, Stripe secret/restricted keys, GCP API
  keys, Azure storage keys, email addresses, phone numbers, IP addresses, full
  URLs, and local file paths. It reports detector labels and physical JSONL line
  numbers, not raw matched values. The command exits with status `2` when
  high-risk findings are present.
- `report` writes a schema-shaped redaction report from the same local scan
  findings. It records hashes, grouped detector classes, counts, and a release
  decision without storing raw matched values.
- `preview` prints a local risk summary with record counts, detector classes,
  counts, and decision state. It does not render raw transcript text or matched
  values.
- `validate-package` runs the local package risk gate. It exits with status `2`
  when unresolved high-risk findings block export, and does not render raw
  transcript text or matched values.
- `validate-events` structurally validates every canonical event against the
  published interaction-event schema envelope: required fields, declared keys,
  enum vocabularies, timestamp format, and event-ID uniqueness. It accepts both
  raw local-review events (text parts) and redacted projections (count parts),
  reports issue codes with record numbers — never raw values — and exits with
  status `1` on any issue. Arbitrary JSONL imported with `od4a import` is not
  OD4A-shaped and will fail this check until normalized.
- `consent-draft` writes a draft consent receipt template bound to the exact
  package manifest hash. It does not record active consent.
- `validate-consent` checks consent receipt scope fields and, when a package
  directory is supplied, verifies that `package_manifest_hash` matches the exact
  package manifest bytes.
- `activate-consent` is the affirmative activation step: it turns a draft
  receipt into an active one bound to the exact current manifest bytes, with
  the actionable withdrawal path supplied via `--withdrawal-url` and/or
  `--withdrawal-email`. It refuses non-draft receipts and drafts whose
  release tier no longer matches the manifest (regenerate the draft with
  `consent-draft` instead of silently changing consent scope), validates the
  activated receipt before writing, and rewrites the receipt in place so the
  manifest's receipt listing stays valid. Re-sign the package afterwards —
  signatures cover the exact receipt bytes.
- `withdraw-consent` writes a withdrawn consent receipt with minimal tombstone
  metadata. It requires an active receipt and does not contact recipients,
  delete external copies, or publish remotely. When the source receipt lives
  under a `receipts/` directory, the withdrawal record must be written inside
  that same directory (the default output already is); an output path outside
  it is refused, because publish gates only sweep `receipts/`. Once the
  withdrawal record exists in `receipts/`, `hf-sample` and `publish-hf` fail
  closed for that package even if the manifest has not been rebuilt.
- `keygen` creates an ed25519 signing keypair: a PEM private key (mode 600)
  and a `<path>.pub` public key. It refuses to overwrite existing key files
  and refuses paths inside a package directory.
- `sign` writes `signatures/manifest.sig.json`, an ed25519 signature over the
  manifest hash plus the exact bytes of every listed consent receipt and
  redaction report. Re-run it after any manifest, receipt, or report change;
  it refuses private keys stored inside the package. See
  [Signing](signing.md).
- `verify-signature` re-checks the package signature the same way the publish
  gates do and prints the signer fingerprint and affirmation counts. `--key`
  pins one expected public key PEM; `--trusted-keys` pins a file of allowed
  signer fingerprints (one `sha256:<64 hex>` per line, `#` comments allowed —
  the fingerprint `keygen`, `sign`, and `verify-signature` print). Malformed
  or empty pin files fail closed.
- `inspect` reads an OD4A package manifest from the current directory or a
  relative package directory and prints a summary without opening any network
  connection.
- The CLI does not upload automatically. Only `publish-hf` contacts an external
  service, and only after the package passes the public-release gates, a user
  supplies a Hugging Face token, and the user passes `--yes`.
- All output should remain free of raw donated data.
- Future commands such as public package preparation, controlled sharing, and
  Parquet writing will build on the same local-first contract.

## Exit codes

- `0` — success.
- `1` — usage errors, unreadable or invalid inputs, and fail-closed refusals
  (overwrite protection, non-empty target directories, failed publish gates,
  failed consent validation).
- `2` — `scan` and `validate-package` found unresolved high-risk findings that
  block export.
- `3` — `redact` suppressed one or more records that could not be verified as
  public-safe; inspect `reports/redaction-report.json` in the output package.

## Promotion to a distributable release tier

`manifest` always writes `release_tier: "local_review"` with placeholder
publisher fields. This is deliberate friction: the CLI cannot mint a
publishable manifest. Promoting a package to `public_release`,
`controlled_research`, or `reproducibility_snapshot` is a manual, reviewed
edit of `metadata/manifest.json` (set the tier, real publisher/steward
contact, license, and `contains_raw_data: false` on every verified file),
after which consent receipts must be re-bound to the exact new manifest hash
and the package re-signed with `od4a sign` (the signature covers the manifest
and receipt bytes, so it goes stale on any of these edits by design).
The checked-in `examples/*` packages show the finished shape.
