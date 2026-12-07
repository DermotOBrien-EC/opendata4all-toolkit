import { copyFile, cp, mkdtemp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const cliPath = resolve(root, "bin", "od4a.mjs");
const adapterFixturesDir = join(root, "examples", "adapter-fixtures");
const openAiApiFixturePath = join(adapterFixturesDir, "openai-api-app-log.jsonl");
const codexHookFixturePath = join(adapterFixturesDir, "codex-hook.jsonl");
const codexNotifyFixturePath = join(adapterFixturesDir, "codex-notify.jsonl");
const claudeCodeHookFixturePath = join(adapterFixturesDir, "claude-code-hook.jsonl");
const redactionCanariesDir = join(root, "examples", "redaction-canaries");
const highRiskSecretCanaryPath = join(redactionCanariesDir, "high-risk-secret.jsonl");
const highRiskAwsAccessKeyCanaryPath = join(redactionCanariesDir, "high-risk-aws-access-key.jsonl");
const highRiskGithubTokenCanaryPath = join(redactionCanariesDir, "high-risk-github-token.jsonl");
const highRiskGithubFineGrainedTokenCanaryPath = join(
  redactionCanariesDir,
  "high-risk-github-fine-grained-token.jsonl",
);
const highRiskPrivateKeyCanaryPath = join(redactionCanariesDir, "high-risk-private-key.jsonl");
const highRiskJwtCanaryPath = join(redactionCanariesDir, "high-risk-jwt.jsonl");
const highRiskSlackTokenCanaryPath = join(redactionCanariesDir, "high-risk-slack-token.jsonl");
const highRiskStripeKeyCanaryPath = join(redactionCanariesDir, "high-risk-stripe-key.jsonl");
const highRiskGcpApiKeyCanaryPath = join(redactionCanariesDir, "high-risk-gcp-api-key.jsonl");
const highRiskAzureStorageKeyCanaryPath = join(redactionCanariesDir, "high-risk-azure-storage-key.jsonl");
const mediumRiskPersonalCanaryPath = join(redactionCanariesDir, "medium-risk-personal.jsonl");
const mediumRiskEnvAssignmentCanaryPath = join(redactionCanariesDir, "medium-risk-env-assignment.jsonl");
const mediumRiskPhoneNumberCanaryPath = join(redactionCanariesDir, "medium-risk-phone-number.jsonl");
const highRiskRedactionCanaries = [
  {
    name: "openai-api-key",
    path: highRiskSecretCanaryPath,
    labels: ["secret.openai_api_key"],
  },
  {
    name: "aws-access-key",
    path: highRiskAwsAccessKeyCanaryPath,
    labels: ["secret.aws_access_key"],
  },
  {
    name: "github-token",
    path: highRiskGithubTokenCanaryPath,
    labels: ["secret.github_token"],
  },
  {
    name: "github-fine-grained-token",
    path: highRiskGithubFineGrainedTokenCanaryPath,
    labels: ["secret.github_fine_grained_token"],
  },
  {
    name: "private-key",
    path: highRiskPrivateKeyCanaryPath,
    labels: ["secret.private_key"],
  },
  {
    name: "jwt",
    path: highRiskJwtCanaryPath,
    labels: ["secret.jwt"],
  },
  {
    name: "slack-token",
    path: highRiskSlackTokenCanaryPath,
    labels: ["secret.slack_token"],
  },
  {
    name: "stripe-key",
    path: highRiskStripeKeyCanaryPath,
    labels: ["secret.stripe_key"],
  },
  {
    name: "gcp-api-key",
    path: highRiskGcpApiKeyCanaryPath,
    labels: ["secret.gcp_api_key"],
  },
  {
    name: "azure-storage-key",
    path: highRiskAzureStorageKeyCanaryPath,
    labels: ["secret.azure_storage_key"],
  },
];

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function runCli(args, options = {}) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd: options.cwd ?? root,
    encoding: "utf8",
  });
}

function sha256Hex(contents) {
  return `sha256:${createHash("sha256").update(contents).digest("hex")}`;
}

async function readJsonlFixture(fixturePath) {
  const text = await readFile(fixturePath, "utf8");
  const records = text
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));

  assert(records.length > 0, `${fixturePath} must contain at least one JSONL record`);
  return records;
}

function stringValues(value) {
  if (typeof value === "string") {
    return [value];
  }

  if (Array.isArray(value)) {
    return value.flatMap((item) => stringValues(item));
  }

  if (value && typeof value === "object") {
    return Object.values(value).flatMap((item) => stringValues(item));
  }

  return [];
}

function assertNoRawValues(text, rawValues, message) {
  for (const rawValue of rawValues) {
    assert(!text.includes(rawValue), message);
  }
}

async function readCliEventTypeRegistry() {
  const cliSource = await readFile(resolve(root, "lib", "events.mjs"), "utf8");
  const registryMatch = cliSource.match(/const eventTypeRegistry = Object\.freeze\(\{([\s\S]*?)\}\);/);
  assert(registryMatch, "CLI should expose a named eventTypeRegistry");
  const values = [...registryMatch[1].matchAll(/:\s*"([^"]+)"/g)].map((match) => match[1]);
  assert(values.length > 0, "eventTypeRegistry should contain at least one event type");
  return new Set(values);
}

function assertEventTypesRegistered(name, events, registeredEventTypes) {
  const emittedTypes = new Set(events.map((event) => event.event_type).filter((value) => typeof value === "string"));
  assert(emittedTypes.size > 0, `${name} should emit event_type values`);
  for (const eventType of emittedTypes) {
    assert(registeredEventTypes.has(eventType), `${name} event_type ${eventType} should be registered`);
  }
}

async function assertHighRiskRedactionCanary({ canary, packageDir, reportPath }) {
  const records = await readJsonlFixture(canary.path);
  const rawValues = records.flatMap((record) => stringValues(record));
  assert(rawValues.length > 0, `${canary.path} must contain raw canary string values`);

  const imported = runCli(["import", canary.path, packageDir]);
  assert(imported.status === 0, `${canary.name} import should accept valid high-risk JSONL`);

  const scan = runCli(["scan"], { cwd: packageDir });
  assert(scan.status === 2, `${canary.name} scan should fail closed when high-risk secrets are found`);
  for (const label of canary.labels) {
    assert(scan.stdout.includes(label), `${canary.name} scan should report ${label}`);
  }
  assertNoRawValues(scan.stdout, rawValues, `${canary.name} scan output must not echo detected values`);

  const preview = runCli(["preview", packageDir]);
  assert(preview.status === 0, `${canary.name} preview should summarize high-risk packages`);
  assert(preview.stdout.includes("Decision: blocked"), `${canary.name} preview should include blocked decisions`);
  for (const label of canary.labels) {
    assert(preview.stdout.includes(label), `${canary.name} preview should include ${label}`);
  }
  assertNoRawValues(preview.stdout, rawValues, `${canary.name} preview must not echo detected values`);

  const packageValidation = runCli(["validate-package", packageDir]);
  assert(packageValidation.status === 2, `${canary.name} validate-package should fail closed on high-risk findings`);
  assert(packageValidation.stdout.includes("Package validation: failed"), `${canary.name} package should fail`);
  assert(packageValidation.stdout.includes("Decision: blocked"), `${canary.name} package should be blocked`);
  assertNoRawValues(packageValidation.stdout, rawValues, `${canary.name} package validation must not echo values`);

  const manifest = runCli(["manifest", packageDir]);
  assert(manifest.status === 0, `${canary.name} manifest should write local review manifests for high-risk packages`);
  assert(manifest.stdout.includes("Validation: failed"), `${canary.name} manifest should report failed validation`);
  assertNoRawValues(manifest.stdout, rawValues, `${canary.name} manifest output must not echo values`);
  const parsedManifest = JSON.parse(await readFile(join(packageDir, "metadata", "manifest.json"), "utf8"));
  assert(parsedManifest.validation.status === "failed", `${canary.name} manifest should record failed validation`);
  assert(
    parsedManifest.validation.notes.includes("blocked finding"),
    `${canary.name} manifest should explain blocked findings without raw values`,
  );
  assertNoRawValues(
    JSON.stringify(parsedManifest),
    rawValues,
    `${canary.name} generated manifest must not include raw values`,
  );

  const report = runCli(["report", packageDir, reportPath]);
  assert(report.status === 0, `${canary.name} report should write high-risk redaction reports`);
  assertNoRawValues(report.stdout, rawValues, `${canary.name} report output must not echo detected values`);
  const parsedReport = JSON.parse(await readFile(reportPath, "utf8"));
  assert(parsedReport.decision === "blocked", `${canary.name} report should be blocked`);
  assert(
    parsedReport.summary.blocked_findings === canary.labels.length,
    `${canary.name} report should count blocked findings`,
  );
  for (const label of canary.labels) {
    assert(JSON.stringify(parsedReport).includes(label), `${canary.name} report should include ${label}`);
  }
  assertNoRawValues(JSON.stringify(parsedReport), rawValues, `${canary.name} report must not include raw values`);
}

async function assertRedactProjectsPackage({ name, packageDir, outputDir }) {
  const sourceEvents = await readJsonlFixture(join(packageDir, "data", "jsonl", "events.jsonl"));
  const rawPartTextValues = sourceEvents.flatMap((event) =>
    Array.isArray(event?.data?.parts)
      ? event.data.parts
          .map((part) => (typeof part?.text === "string" ? part.text : ""))
          .filter((text) => text.length > 0)
      : [],
  );

  assert(rawPartTextValues.length > 0, `${name} should include raw part text in the source fixture`);

  const redact = runCli(["redact", packageDir, outputDir]);
  assert(redact.status === 0, `${name} redact should project known-vocabulary records without suppression`);
  assert(redact.stdout.includes("Records suppressed: 0"), `${name} redact should report zero suppressions`);
  assertNoRawValues(redact.stdout, rawPartTextValues, `${name} redact output must not echo raw source text`);

  const outputText = await readFile(join(outputDir, "data", "jsonl", "events.jsonl"), "utf8");
  assertNoRawValues(outputText, rawPartTextValues, `${name} redacted JSONL must not include raw source text`);
  const outputEvents = outputText
    .trim()
    .split("\n")
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line));
  assert(outputEvents.length > 0, `${name} redact should project at least one record`);
  assert(outputEvents.length === sourceEvents.length, `${name} redact should project every known-vocabulary record`);
  assert(
    outputEvents.every((event) => event.data?.raw_data_capable === false && event.data?.content_release_level === "public_safe_redacted"),
    `${name} redacted records should be verified public-safe projections`,
  );
  assert(
    outputEvents.every((event) =>
      Array.isArray(event.data?.parts) &&
      event.data.parts.every((part) => !("text" in part) && Number.isInteger(part.char_count) && Number.isInteger(part.word_count)),
    ),
    `${name} redacted parts should contain derived counts but no raw text`,
  );

  const reportText = await readFile(join(outputDir, "reports", "redaction-report.json"), "utf8");
  assertNoRawValues(reportText, rawPartTextValues, `${name} redaction report must not include raw source text`);
  const report = JSON.parse(reportText);
  assert(report.summary?.suppressed_records === 0, `${name} redaction report should have zero suppressions`);
  assert(report.summary?.review_required === false, `${name} redaction report should not require review`);
}

async function copyMinimalExamplePackage(targetDir) {
  const sourceDir = join(root, "examples", "minimal-package");
  await mkdir(join(targetDir, "data", "jsonl"), { recursive: true });
  await mkdir(join(targetDir, "metadata"), { recursive: true });
  await mkdir(join(targetDir, "receipts"), { recursive: true });
  await mkdir(join(targetDir, "reports"), { recursive: true });
  await mkdir(join(targetDir, "signatures"), { recursive: true });

  for (const relativePath of [
    join("data", "jsonl", "events.jsonl"),
    join("metadata", "manifest.json"),
    join("receipts", "consent-001.json"),
    join("reports", "redaction-report.json"),
    join("signatures", "manifest.sig.json"),
  ]) {
    await copyFile(join(sourceDir, relativePath), join(targetDir, relativePath));
  }
}

async function main() {
  const workDir = await mkdtemp(join(tmpdir(), "od4a-cli-"));
  const packageDir = join(workDir, "package");
  const openAiPackageDir = join(workDir, "openai-package");
  const derivedTablesDir = join(workDir, "derived-tables");
  const hfSampleDir = join(workDir, "hf-sample");
  const blockedHfSampleDir = join(workDir, "blocked-hf-sample");
  const missingRawFlagPackageDir = join(workDir, "missing-raw-flag-package");
  const missingRawFlagHfSampleDir = join(workDir, "missing-raw-flag-hf-sample");
  const reviewRequiredReportPackageDir = join(workDir, "review-required-report-package");
  const reviewRequiredReportHfSampleDir = join(workDir, "review-required-report-hf-sample");
  const malformedPublishPackageDir = join(workDir, "malformed-publish-package");
  const codexPackageDir = join(workDir, "codex-package");
  const codexDerivedTablesDir = join(workDir, "codex-derived-tables");
  const claudePackageDir = join(workDir, "claude-package");
  const redactSourcePackageDir = join(workDir, "redact-source-package");
  const redactOutputDir = join(workDir, "redact-output-package");
  const redactNonEmptyOutputDir = join(workDir, "redact-non-empty-output");
  const redactCleanPackageDir = join(workDir, "redact-clean-package");
  const redactCleanOutputDir = join(workDir, "redact-clean-output-package");
  const redactMinimalExampleOutputDir = join(workDir, "redact-minimal-example-output");
  const redactPublicSafeExampleOutputDir = join(workDir, "redact-public-safe-example-output");
  const sourcePath = join(workDir, "records.jsonl");
  const exportPath = join(workDir, "exported.jsonl");
  const jsonl = '{"id":1}\r\n\r\n{"id":2}\r\n';
  const withdrawnGatePackageDir = join(workDir, "withdrawn-gate-package");
  const withdrawnGateHfSampleDir = join(workDir, "withdrawn-gate-hf-sample");
  const unlistedReceiptPackageDir = join(workDir, "unlisted-receipt-package");
  const unlistedReceiptHfSampleDir = join(workDir, "unlisted-receipt-hf-sample");
  const draftReceiptPackageDir = join(workDir, "draft-receipt-package");
  const draftReceiptHfSampleDir = join(workDir, "draft-receipt-hf-sample");
  const piiPackageDir = join(workDir, "pii-package");
  const phonePackageDir = join(workDir, "phone-package");
  const phoneNegativePackageDir = join(workDir, "phone-negative-package");
  const phoneNegativeFixturePath = join(workDir, "phone-negative.jsonl");
  const envPackageDir = join(workDir, "env-package");
  const invalidImportPackageDir = join(workDir, "invalid-import-package");
  const malformedEventsPackageDir = join(workDir, "malformed-events-package");
  const missingTimestampFixturePath = join(workDir, "missing-timestamp.jsonl");
  const missingTimestampPackageDir = join(workDir, "missing-timestamp-package");
  const registeredEventTypes = await readCliEventTypeRegistry();

  const help = runCli(["help"]);
  assert(help.status === 0, "help command should succeed");
  for (const command of [
    "activate-consent",
    "consent-draft",
    "dataset-card",
    "derive-tables",
    "init",
    "import",
    "import-claude-code-hook",
    "import-codex-hook",
    "import-openai-api",
    "manifest",
    "export",
    "hf-sample",
    "inspect",
    "keygen",
    "preview",
    "publish-hf",
    "redact",
    "report",
    "scan",
    "sign",
    "validate",
    "validate-consent",
    "validate-events",
    "validate-examples",
    "validate-package",
    "validate-policy",
    "validate-schemas",
    "validate-secrets",
    "verify-signature",
    "validate-templates",
    "validate-versions",
    "withdraw-consent",
  ]) {
    assert(help.stdout.includes(`od4a ${command}`), `help should list ${command}`);
  }

  const validateSchemas = runCli(["validate-schemas"]);
  assert(validateSchemas.status === 0, "validate-schemas command should succeed");

  const validateVersions = runCli(["validate-versions"]);
  assert(validateVersions.status === 0, "validate-versions command should succeed");
  assert(
    validateVersions.stdout.includes("Schema version validation: passed"),
    "validate-versions should run schema version checks",
  );

  const validateExamples = runCli(["validate-examples"]);
  assert(validateExamples.status === 0, "validate-examples command should succeed");

  const validateTemplates = runCli(["validate-templates"]);
  assert(validateTemplates.status === 0, "validate-templates command should succeed");
  assert(
    validateTemplates.stdout.includes("Validated 2 controlled-access/data-use templates."),
    "validate-templates should run controlled-access/data-use template checks",
  );

  const validateSecrets = runCli(["validate-secrets"]);
  assert(validateSecrets.status === 0, "validate-secrets command should succeed");
  assert(
    validateSecrets.stdout.includes("Repository secret scan: passed"),
    "validate-secrets should run repository secret checks",
  );

  const validatePolicy = runCli(["validate-policy"]);
  assert(validatePolicy.status === 0, "validate-policy command should succeed");
  assert(
    validatePolicy.stdout.includes("Repository policy validation: passed"),
    "validate-policy should run repository policy checks",
  );

  for (const exampleName of [
    "minimal-package",
    "public-safe-conversation-package",
    "controlled-research-package",
    "reproducibility-snapshot-package",
  ]) {
    assertEventTypesRegistered(
      `${exampleName} example package`,
      await readJsonlFixture(join(root, "examples", exampleName, "data", "jsonl", "events.jsonl")),
      registeredEventTypes,
    );
    const exampleEventValidation = runCli(["validate-events", join(root, "examples", exampleName)]);
    assert(exampleEventValidation.status === 0, `${exampleName} events should pass envelope validation`);
    assert(
      exampleEventValidation.stdout.includes("Event validation: passed"),
      `${exampleName} envelope validation should report success`,
    );
  }

  const validate = runCli(["validate"]);
  assert(validate.status === 0, "validate command should succeed");
  assert(validate.stdout.includes("Validated 5 schema files."), "validate should run schema checks");
  assert(
    validate.stdout.includes("Schema version validation: passed"),
    "validate should run schema version checks",
  );

  // A failing repository check must propagate through the `od4a validate`
  // script loop as a nonzero exit, not be swallowed by later checks.
  const brokenRepoDir = join(workDir, "broken-repo");
  await cp(root, brokenRepoDir, {
    recursive: true,
    filter: (source) => {
      const relativeSource = relative(root, source);
      return relativeSource !== ".git" && !relativeSource.startsWith(`.git${sep}`);
    },
  });
  const brokenExampleEventsPath = join(brokenRepoDir, "examples", "minimal-package", "data", "jsonl", "events.jsonl");
  await writeFile(brokenExampleEventsPath, `${await readFile(brokenExampleEventsPath, "utf8")}\n`);
  const brokenValidate = spawnSync(process.execPath, [join(brokenRepoDir, "bin", "od4a.mjs"), "validate"], {
    cwd: brokenRepoDir,
    encoding: "utf8",
  });
  assert(brokenValidate.status !== 0, "validate must exit nonzero when a repository check fails");
  assert(
    brokenValidate.stdout.includes("Validated 5 schema files."),
    "validate should run checks preceding the failing one",
  );
  assert(
    brokenValidate.stderr.includes("sha256 must match file contents"),
    "validate should surface the failing check's error",
  );
  assert(validate.stdout.includes("Validated 4 example packages."), "validate should run example checks");
  assert(
    validate.stdout.includes("Repository secret scan: passed"),
    "validate should run repository secret checks",
  );
  assert(
    validate.stdout.includes("Repository policy validation: passed"),
    "validate should run repository policy checks",
  );
  assert(
    validate.stdout.includes("Validated 2 controlled-access/data-use templates."),
    "validate should run template checks",
  );
  assert(
    !validate.stdout.includes("Validated od4a CLI commands."),
    "od4a validate must not recursively invoke CLI regression checks",
  );

  const init = runCli(["init", packageDir]);
  assert(init.status === 0, "init command should succeed");

  for (const relativePath of [
    "README.md",
    "data/jsonl/.gitkeep",
    "metadata/.gitkeep",
    "receipts/.gitkeep",
    "reports/.gitkeep",
    "signatures/.gitkeep",
  ]) {
    await readFile(join(packageDir, relativePath), "utf8");
  }

  const initAgain = runCli(["init", packageDir]);
  assert(initAgain.status !== 0, "init should reject non-empty directories");

  await writeFile(sourcePath, jsonl);
  const imported = runCli(["import", sourcePath, packageDir]);
  assert(imported.status === 0, "import command should succeed");
  assert(
    (await readFile(join(packageDir, "data", "jsonl", "events.jsonl"), "utf8")) === jsonl,
    "import should preserve original JSONL bytes",
  );

  const reimport = runCli(["import", sourcePath, packageDir]);
  assert(reimport.status === 1, "import should refuse to overwrite an existing canonical JSONL");
  assert(
    reimport.stderr.includes("Refusing to overwrite existing canonical JSONL"),
    "import should explain canonical JSONL overwrite refusal",
  );
  assert(
    (await readFile(join(packageDir, "data", "jsonl", "events.jsonl"), "utf8")) === jsonl,
    "rejected re-import must preserve existing canonical JSONL bytes",
  );

  const nonEventValidation = runCli(["validate-events", packageDir]);
  assert(nonEventValidation.status === 1, "validate-events should fail arbitrary non-OD4A JSONL");
  assert(
    nonEventValidation.stdout.includes("Event validation: failed"),
    "validate-events should report failure for non-OD4A JSONL",
  );

  const validEnvelopeEvent = {
    schema_version: "0.1.0",
    event_id: "event-envelope-001",
    event_type: "org.opendata4all.message.created",
    event_time: "2026-06-30T10:00:00.000Z",
    source: { harness: "manual_fixture", adapter_name: "od4a-manual-jsonl" },
    conversation_id: "conversation-envelope-001",
    sequence: 0,
    actor: { type: "user" },
    consent: { status: "unknown", scope: ["local_preview"], receipt_id: "pending" },
    risk: { severity: "none", labels: [] },
    provenance: { trust_level: "user_supplied" },
    data: { kind: "message", parts: [{ type: "text", text: "Envelope validation fixture." }] },
  };
  const malformedEnvelopeEvent = {
    ...validEnvelopeEvent,
    event_type: "not-a-registered-type",
    surprise: true,
    actor: { type: "alien" },
  };
  delete malformedEnvelopeEvent.consent;
  await mkdir(join(malformedEventsPackageDir, "data", "jsonl"), { recursive: true });
  await writeFile(
    join(malformedEventsPackageDir, "data", "jsonl", "events.jsonl"),
    `${JSON.stringify(validEnvelopeEvent)}\n${JSON.stringify(malformedEnvelopeEvent)}\n`,
  );
  const malformedEventValidation = runCli(["validate-events", malformedEventsPackageDir]);
  assert(malformedEventValidation.status === 1, "validate-events should fail malformed OD4A events");
  for (const issue of [
    "record 2: unknown_key:record.surprise",
    "record 2: event_type_invalid",
    "record 2: enum_invalid:actor.type",
    "record 2: missing_required:record.consent",
    "record 2: duplicate_event_id:first_seen_record_1",
  ]) {
    assert(malformedEventValidation.stdout.includes(issue), `validate-events should report ${issue}`);
  }

  // Date.parse alone rolls impossible calendar dates into the next month;
  // envelope validation must reject them instead.
  const impossibleDatePackageDir = join(workDir, "impossible-date-package");
  await mkdir(join(impossibleDatePackageDir, "data", "jsonl"), { recursive: true });
  await writeFile(
    join(impossibleDatePackageDir, "data", "jsonl", "events.jsonl"),
    `${JSON.stringify({ ...validEnvelopeEvent, event_time: "2026-02-30T12:00:00.000Z" })}\n`,
  );
  const impossibleDateValidation = runCli(["validate-events", impossibleDatePackageDir]);
  assert(impossibleDateValidation.status === 1, "validate-events should reject impossible calendar dates");
  assert(
    impossibleDateValidation.stdout.includes("record 1: timestamp_invalid:event_time"),
    "validate-events should report impossible event_time values",
  );

  const cleanScan = runCli(["scan", packageDir]);
  assert(cleanScan.status === 0, "scan should pass clean JSONL");
  assert(cleanScan.stdout.includes("Findings: 0"), "scan should report zero findings");

  const cleanPackageValidation = runCli(["validate-package", packageDir]);
  assert(cleanPackageValidation.status === 0, "validate-package should pass clean JSONL");
  assert(
    cleanPackageValidation.stdout.includes("Package validation: passed"),
    "clean package validation should pass",
  );

  const exportedStdout = runCli(["export", packageDir]);
  assert(exportedStdout.status === 0, "stdout export should succeed");
  assert(exportedStdout.stdout === jsonl, "stdout export should match imported JSONL");

  const exportedFile = runCli(["export", packageDir, exportPath]);
  assert(exportedFile.status === 0, "file export should succeed");
  assert((await readFile(exportPath, "utf8")) === jsonl, "file export should match imported JSONL");

  const openAiImport = runCli(["import-openai-api", openAiApiFixturePath, openAiPackageDir]);
  assert(openAiImport.status === 0, "import-openai-api command should succeed");
  const openAiEventsPath = join(openAiPackageDir, "data", "jsonl", "events.jsonl");
  const openAiEventText = await readFile(openAiEventsPath, "utf8");
  const openAiEvents = openAiEventText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert(openAiEvents.length === 6, "import-openai-api should normalize input and output messages");
  assertEventTypesRegistered("OpenAI API importer", openAiEvents, registeredEventTypes);
  assert(
    new Set(openAiEvents.map((event) => event.event_id)).size === openAiEvents.length,
    "duplicate OpenAI API log records should still produce unique event IDs",
  );
  assert(
    openAiEvents.every((event) => event.source.adapter_name === "od4a-openai-api-app-log"),
    "OpenAI API events should identify the source adapter",
  );
  assert(
    openAiEvents.every((event) => event.source.capture_method === "manual_import"),
    "OpenAI API events should use manual_import capture method",
  );
  assert(
    openAiEvents.every((event) => event.provenance.trust_level === "user_supplied"),
    "OpenAI API events should mark app-side logs as user-supplied",
  );
  assert(
    openAiEvents.every((event) => /^sha256:[a-f0-9]{64}$/.test(event.provenance.raw_source_hash)),
    "OpenAI API events should carry per-source-line hashes",
  );
  assert(openAiEvents[0].actor.type === "user", "OpenAI API user messages should map to user actor type");
  assert(openAiEvents[1].actor.type === "assistant", "OpenAI API assistant messages should map to assistant actor type");
  assert(
    openAiEvents[2].data.parts[0].text === "What should adapters avoid?",
    "OpenAI API input fields should normalize to user text parts",
  );
  assert(
    openAiEvents[3].data.parts[0].text === "Private app internals and undocumented storage.",
    "OpenAI API output_text fields should normalize to assistant text parts",
  );
  const openAiReimport = runCli(["import-openai-api", openAiApiFixturePath, openAiPackageDir]);
  assert(openAiReimport.status === 1, "import-openai-api should refuse to overwrite an existing canonical JSONL");
  assert(
    openAiReimport.stderr.includes("Refusing to overwrite existing canonical JSONL"),
    "import-openai-api should explain canonical JSONL overwrite refusal",
  );
  assert(
    (await readFile(openAiEventsPath, "utf8")) === openAiEventText,
    "rejected adapter re-import must preserve existing canonical JSONL bytes",
  );

  await writeFile(
    missingTimestampFixturePath,
    `${JSON.stringify({ messages: [{ role: "user", content: "No timestamp on this record." }] })}\n`,
  );
  const missingTimestampImport = runCli(["import-openai-api", missingTimestampFixturePath, missingTimestampPackageDir]);
  assert(missingTimestampImport.status === 1, "import-openai-api should fail closed on records without timestamps");
  assert(
    missingTimestampImport.stderr.includes("Missing or unparseable timestamp on line 1"),
    "import-openai-api should identify the record missing a timestamp",
  );

  const openAiScan = runCli(["scan", openAiPackageDir]);
  assert(openAiScan.status === 0, "scan should accept normalized OpenAI API events");
  const openAiManifest = runCli(["manifest", openAiPackageDir]);
  assert(openAiManifest.status === 0, "manifest command should succeed");
  assert(openAiManifest.stdout.includes("Release tier: local_review"), "manifest should summarize local review tier");
  const parsedOpenAiManifest = JSON.parse(await readFile(join(openAiPackageDir, "metadata", "manifest.json"), "utf8"));
  const openAiManifestFile = parsedOpenAiManifest.files.find((file) => file.path === "data/jsonl/events.jsonl");
  assert(parsedOpenAiManifest.release_tier === "local_review", "generated manifests should default to local review");
  assert(parsedOpenAiManifest.validation.status === "passed", "clean generated manifests should pass local validation");
  assert(
    parsedOpenAiManifest.source_adapters.some((adapter) => adapter.name === "od4a-openai-api-app-log"),
    "generated manifests should infer source adapter metadata from OD4A events",
  );
  assert(openAiManifestFile.sha256 === sha256Hex(openAiEventText), "generated manifests should include file checksum");
  assert(
    openAiManifestFile.bytes === Buffer.byteLength(openAiEventText),
    "generated manifests should include file byte count",
  );
  assert(openAiManifestFile.row_count === openAiEvents.length, "generated manifests should include JSONL row count");
  assert(openAiManifestFile.contains_raw_data === true, "generated local review manifests should fail closed on raw data");
  const openAiDatasetCard = runCli(["dataset-card", openAiPackageDir]);
  assert(openAiDatasetCard.status === 0, "dataset-card command should succeed");
  assert(openAiDatasetCard.stdout.includes("Release tier: local_review"), "dataset-card should summarize release tier");
  const openAiCardText = await readFile(join(openAiPackageDir, "metadata", "dataset-card.md"), "utf8");
  assert(openAiCardText.includes("# od4a-openai-package"), "dataset-card should include package id");
  assert(openAiCardText.includes("od4a-openai-api-app-log"), "dataset-card should include source adapter metadata");
  assert(openAiCardText.includes("Files marked as raw data: 1"), "dataset-card should summarize raw file count");
  assert(openAiCardText.includes("Local review only"), "dataset-card should warn about local-review packages");
  for (const rawValue of [
    "Summarize consent requirements.",
    "Use explicit, revocable consent.",
    "Private app internals and undocumented storage.",
  ]) {
    assert(!openAiCardText.includes(rawValue), "dataset-card must not include raw event text");
  }

  const derivedTables = runCli(["derive-tables", openAiPackageDir, derivedTablesDir]);
  assert(derivedTables.status === 0, "derive-tables command should succeed");
  assert(derivedTables.stdout.includes("Schema:"), "derive-tables should summarize the schema sidecar");
  assert(derivedTables.stdout.includes("Raw text included: no"), "derive-tables should summarize raw-text policy");
  const derivedEventText = await readFile(join(derivedTablesDir, "events.jsonl"), "utf8");
  const derivedEventSchemaText = await readFile(join(derivedTablesDir, "events.schema.json"), "utf8");
  const derivedEventSchema = JSON.parse(derivedEventSchemaText);
  const derivedEventRows = derivedEventText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  const derivedColumnNames = derivedEventSchema.columns.map((column) => column.name);
  assert(derivedEventRows.length === openAiEvents.length, "derive-tables should preserve event row count");
  assert(derivedEventSchema.table === "events", "derive-tables should write the event table schema");
  assert(derivedEventSchema.row_count === openAiEvents.length, "derived table schema should record row count");
  assert(derivedEventSchema.raw_data_included === false, "derived table schema should declare raw-data exclusion");
  assert(
    derivedColumnNames.includes("text_char_count") && derivedColumnNames.includes("has_tool_command"),
    "derived table schema should describe derived metric columns",
  );
  assert(
    derivedEventRows.every((row) => row.table === "events" && row.schema_version === "0.1.0"),
    "derive-tables should write versioned event table rows",
  );
  assert(
    derivedEventRows.some((row) => row.text_part_count === 1 && row.text_char_count > 0),
    "derive-tables should include text count metrics",
  );
  assert(
    derivedEventRows.every((row) => !("text" in row) && !("command" in row)),
    "derive-tables should not include raw text or command fields",
  );
  for (const rawValue of [
    "Summarize consent requirements.",
    "Use explicit, revocable consent.",
    "Private app internals and undocumented storage.",
  ]) {
    assert(!derivedEventText.includes(rawValue), "derived tables must not include raw event text");
    assert(!derivedEventSchemaText.includes(rawValue), "derived table schemas must not include raw event text");
    assert(!derivedTables.stdout.includes(rawValue), "derive-tables output must not echo raw event text");
  }
  const unsafeDerivedTables = runCli(["derive-tables", openAiPackageDir, join(openAiPackageDir, "data", "jsonl")]);
  assert(unsafeDerivedTables.status === 1, "derive-tables should reject output paths that overwrite canonical JSONL");
  assert(
    unsafeDerivedTables.stderr.includes("Refusing to overwrite canonical JSONL"),
    "derive-tables should explain canonical JSONL overwrite rejection",
  );
  assert(
    (await readFile(openAiEventsPath, "utf8")) === openAiEventText,
    "derive-tables overwrite rejection must preserve canonical JSONL bytes",
  );

  const blockedHfSample = runCli(["hf-sample", openAiPackageDir, blockedHfSampleDir]);
  assert(blockedHfSample.status === 1, "hf-sample should reject local-review packages");
  assert(
    blockedHfSample.stdout.includes("release_tier_must_be_public_release"),
    "hf-sample should explain release-tier failures",
  );
  for (const rawValue of [
    "Summarize consent requirements.",
    "Use explicit, revocable consent.",
    "Private app internals and undocumented storage.",
  ]) {
    assert(!blockedHfSample.stdout.includes(rawValue), "hf-sample rejection output must not echo raw event text");
  }

  const blockedPublishHf = runCli([
    "publish-hf",
    openAiPackageDir,
    "--repo",
    "opendata4all/local-review-blocked",
    "--dry-run",
  ]);
  assert(blockedPublishHf.status === 1, "publish-hf should reject local-review packages before any upload");
  assert(
    blockedPublishHf.stdout.includes("release_tier_must_be_public_release"),
    "publish-hf should explain release-tier failures",
  );
  for (const rawValue of [
    "Summarize consent requirements.",
    "Use explicit, revocable consent.",
    "Private app internals and undocumented storage.",
  ]) {
    assert(!blockedPublishHf.stdout.includes(rawValue), "publish-hf rejection output must not echo raw event text");
  }

  const hfSample = runCli(["hf-sample", "examples/minimal-package", hfSampleDir]);
  assert(hfSample.status === 0, "hf-sample should materialize public-safe examples");
  assert(hfSample.stdout.includes("Release tier: public_release"), "hf-sample should summarize release tier");
  const hfReadme = await readFile(join(hfSampleDir, "README.md"), "utf8");
  assert(hfReadme.includes("configs:"), "hf-sample README should include Hugging Face data_files config");
  assert(hfReadme.includes('path: "data/jsonl/events.jsonl"'), "hf-sample README should point to JSONL data");
  assert(hfReadme.includes("public-safe"), "hf-sample README should carry public-safe metadata");
  assert(
    !hfReadme.includes("Synthetic prompt for schema validation."),
    "hf-sample README must not include raw event text",
  );
  assert(
    (await readFile(join(hfSampleDir, "data", "jsonl", "events.jsonl"), "utf8")) ===
      (await readFile(join(root, "examples", "minimal-package", "data", "jsonl", "events.jsonl"), "utf8")),
    "hf-sample should copy the package JSONL without changing bytes",
  );
  await readFile(join(hfSampleDir, "metadata", "manifest.json"), "utf8");
  await readFile(join(hfSampleDir, "receipts", "consent-001.json"), "utf8");
  await readFile(join(hfSampleDir, "reports", "redaction-report.json"), "utf8");

  const publishHfDryRun = runCli([
    "publish-hf",
    "examples/minimal-package",
    "--repo",
    "opendata4all/example-minimal-public",
    "--dry-run",
  ]);
  assert(publishHfDryRun.status === 0, "publish-hf dry-run should accept public-safe examples without a token");
  assert(
    publishHfDryRun.stdout.includes("Hugging Face public publish: ready"),
    "publish-hf dry-run should summarize readiness",
  );
  assert(
    publishHfDryRun.stdout.includes("https://huggingface.co/datasets/opendata4all/example-minimal-public"),
    "publish-hf dry-run should print the target dataset URL",
  );
  assert(publishHfDryRun.stdout.includes("Dry run:"), "publish-hf dry-run must not upload");
  assert(
    !publishHfDryRun.stdout.includes("Synthetic prompt for schema validation."),
    "publish-hf dry-run output must not include raw event text",
  );

  const publishHfWithoutYes = runCli([
    "publish-hf",
    "examples/minimal-package",
    "--repo",
    "opendata4all/example-minimal-public",
  ]);
  assert(publishHfWithoutYes.status === 1, "publish-hf should require explicit --yes before uploads");
  assert(
    publishHfWithoutYes.stderr.includes("Refusing to upload without --yes"),
    "publish-hf should explain the explicit confirmation requirement",
  );

  await mkdir(join(malformedPublishPackageDir, "metadata"), { recursive: true });
  await writeFile(
    join(malformedPublishPackageDir, "metadata", "manifest.json"),
    `${JSON.stringify({
      schema_version: "0.1.0",
      package_id: "od4a-malformed-publish-check",
      version: "0.1.0",
      release_tier: "public_release",
      validation: { status: "passed" },
    })}\n`,
  );
  const malformedPublish = runCli([
    "publish-hf",
    malformedPublishPackageDir,
    "--repo",
    "opendata4all/malformed-publish-check",
    "--dry-run",
  ]);
  assert(malformedPublish.status === 1, "publish-hf should fail closed on malformed manifests");
  assert(
    malformedPublish.stdout.includes("manifest_files_required"),
    "publish-hf should report validation issues for malformed manifests instead of throwing",
  );

  await mkdir(join(missingRawFlagPackageDir, "data", "jsonl"), { recursive: true });
  await mkdir(join(missingRawFlagPackageDir, "metadata"), { recursive: true });
  await mkdir(join(missingRawFlagPackageDir, "receipts"), { recursive: true });
  await mkdir(join(missingRawFlagPackageDir, "reports"), { recursive: true });
  await copyFile(
    join(root, "examples", "minimal-package", "data", "jsonl", "events.jsonl"),
    join(missingRawFlagPackageDir, "data", "jsonl", "events.jsonl"),
  );
  await copyFile(
    join(root, "examples", "minimal-package", "reports", "redaction-report.json"),
    join(missingRawFlagPackageDir, "reports", "redaction-report.json"),
  );
  const missingRawFlagManifest = JSON.parse(
    await readFile(join(root, "examples", "minimal-package", "metadata", "manifest.json"), "utf8"),
  );
  delete missingRawFlagManifest.files[0].contains_raw_data;
  const missingRawFlagManifestText = `${JSON.stringify(missingRawFlagManifest, null, 2)}\n`;
  const missingRawFlagReceipt = JSON.parse(
    await readFile(join(root, "examples", "minimal-package", "receipts", "consent-001.json"), "utf8"),
  );
  missingRawFlagReceipt.package_manifest_hash = sha256Hex(missingRawFlagManifestText);
  await writeFile(join(missingRawFlagPackageDir, "metadata", "manifest.json"), missingRawFlagManifestText);
  await writeFile(
    join(missingRawFlagPackageDir, "receipts", "consent-001.json"),
    `${JSON.stringify(missingRawFlagReceipt, null, 2)}\n`,
  );
  const missingRawFlagHfSample = runCli(["hf-sample", missingRawFlagPackageDir, missingRawFlagHfSampleDir]);
  assert(missingRawFlagHfSample.status === 1, "hf-sample should reject files without explicit raw-data flags");
  assert(
    missingRawFlagHfSample.stdout.includes("contains_raw_data_false_required:data/jsonl/events.jsonl"),
    "hf-sample should require explicit contains_raw_data false for copied files",
  );

  await mkdir(join(reviewRequiredReportPackageDir, "data", "jsonl"), { recursive: true });
  await mkdir(join(reviewRequiredReportPackageDir, "metadata"), { recursive: true });
  await mkdir(join(reviewRequiredReportPackageDir, "receipts"), { recursive: true });
  await mkdir(join(reviewRequiredReportPackageDir, "reports"), { recursive: true });
  await copyFile(
    join(root, "examples", "minimal-package", "data", "jsonl", "events.jsonl"),
    join(reviewRequiredReportPackageDir, "data", "jsonl", "events.jsonl"),
  );
  await copyFile(
    join(root, "examples", "minimal-package", "metadata", "manifest.json"),
    join(reviewRequiredReportPackageDir, "metadata", "manifest.json"),
  );
  await copyFile(
    join(root, "examples", "minimal-package", "receipts", "consent-001.json"),
    join(reviewRequiredReportPackageDir, "receipts", "consent-001.json"),
  );
  const reviewRequiredReport = JSON.parse(
    await readFile(join(root, "examples", "minimal-package", "reports", "redaction-report.json"), "utf8"),
  );
  reviewRequiredReport.summary.review_required = true;
  reviewRequiredReport.summary.suppressed_records = 1;
  await writeFile(
    join(reviewRequiredReportPackageDir, "reports", "redaction-report.json"),
    `${JSON.stringify(reviewRequiredReport, null, 2)}\n`,
  );
  const reviewRequiredHfSample = runCli(["hf-sample", reviewRequiredReportPackageDir, reviewRequiredReportHfSampleDir]);
  assert(reviewRequiredHfSample.status === 1, "hf-sample should reject review-required redaction reports");
  assert(
    reviewRequiredHfSample.stdout.includes("redaction_report_review_required:reports/redaction-report.json"),
    "hf-sample should require redaction reports with review_required false",
  );
  assert(
    reviewRequiredHfSample.stdout.includes("redaction_report_suppressed_records:reports/redaction-report.json"),
    "hf-sample should reject redaction reports with suppressed records",
  );

  await copyMinimalExamplePackage(withdrawnGatePackageDir);
  const gateWithdrawal = runCli(["withdraw-consent", join("receipts", "consent-001.json")], {
    cwd: withdrawnGatePackageDir,
  });
  assert(gateWithdrawal.status === 0, "withdraw-consent should write withdrawal records for example receipts");
  const withdrawnGateHfSample = runCli(["hf-sample", withdrawnGatePackageDir, withdrawnGateHfSampleDir]);
  assert(withdrawnGateHfSample.status === 1, "hf-sample must fail closed once a withdrawal record exists");
  assert(
    withdrawnGateHfSample.stdout.includes(
      "terminal_consent_receipt_present:receipts/consent-example-001-withdrawn.json",
    ),
    "hf-sample should report the terminal consent receipt blocking the package",
  );
  const withdrawnGatePublish = runCli([
    "publish-hf",
    withdrawnGatePackageDir,
    "--repo",
    "opendata4all/withdrawn-gate-check",
    "--dry-run",
  ]);
  assert(withdrawnGatePublish.status === 1, "publish-hf must fail closed once a withdrawal record exists");
  assert(
    withdrawnGatePublish.stdout.includes(
      "terminal_consent_receipt_present:receipts/consent-example-001-withdrawn.json",
    ),
    "publish-hf should report the terminal consent receipt blocking the package",
  );

  await copyMinimalExamplePackage(unlistedReceiptPackageDir);
  const listedGateReceipt = JSON.parse(
    await readFile(join(unlistedReceiptPackageDir, "receipts", "consent-001.json"), "utf8"),
  );
  await writeFile(
    join(unlistedReceiptPackageDir, "receipts", "consent-002.json"),
    `${JSON.stringify({ ...listedGateReceipt, receipt_id: "consent-example-002" }, null, 2)}\n`,
  );
  const unlistedReceiptHfSample = runCli(["hf-sample", unlistedReceiptPackageDir, unlistedReceiptHfSampleDir]);
  assert(unlistedReceiptHfSample.status === 1, "hf-sample must fail closed on receipts missing from the manifest");
  assert(
    unlistedReceiptHfSample.stdout.includes("consent_receipt_not_in_manifest:receipts/consent-002.json"),
    "hf-sample should report unlisted non-draft consent receipts",
  );

  await copyMinimalExamplePackage(draftReceiptPackageDir);
  await writeFile(
    join(draftReceiptPackageDir, "receipts", "consent-draft.json"),
    `${JSON.stringify({ ...listedGateReceipt, receipt_id: "consent-example-draft", status: "draft" }, null, 2)}\n`,
  );
  const draftReceiptHfSample = runCli(["hf-sample", draftReceiptPackageDir, draftReceiptHfSampleDir]);
  assert(
    draftReceiptHfSample.status === 0,
    "hf-sample should still accept packages holding draft consent receipts",
  );

  // The receipts sweep must cover nested directories, non-lowercase
  // extensions, and unparseable files — a withdrawal record anywhere under
  // receipts/ has to block publication.
  const nestedWithdrawalPackageDir = join(workDir, "nested-withdrawal-package");
  const nestedWithdrawalHfSampleDir = join(workDir, "nested-withdrawal-hf-sample");
  await copyMinimalExamplePackage(nestedWithdrawalPackageDir);
  const nestedWithdrawal = runCli(
    [
      "withdraw-consent",
      join("receipts", "consent-001.json"),
      join("receipts", "withdrawals", "consent-001-withdrawn.json"),
    ],
    { cwd: nestedWithdrawalPackageDir },
  );
  assert(nestedWithdrawal.status === 0, "withdraw-consent should allow nested output inside receipts/");
  const nestedWithdrawalHfSample = runCli(["hf-sample", nestedWithdrawalPackageDir, nestedWithdrawalHfSampleDir]);
  assert(nestedWithdrawalHfSample.status === 1, "hf-sample must fail closed on nested withdrawal records");
  assert(
    nestedWithdrawalHfSample.stdout.includes(
      "terminal_consent_receipt_present:receipts/withdrawals/consent-001-withdrawn.json",
    ),
    "hf-sample should sweep nested receipts directories",
  );
  const nestedWithdrawalPublish = runCli([
    "publish-hf",
    nestedWithdrawalPackageDir,
    "--repo",
    "opendata4all/nested-withdrawal-check",
    "--dry-run",
  ]);
  assert(nestedWithdrawalPublish.status === 1, "publish-hf must fail closed on nested withdrawal records");
  assert(
    nestedWithdrawalPublish.stdout.includes(
      "terminal_consent_receipt_present:receipts/withdrawals/consent-001-withdrawn.json",
    ),
    "publish-hf should sweep nested receipts directories",
  );

  const uppercaseReceiptPackageDir = join(workDir, "uppercase-receipt-package");
  const uppercaseReceiptHfSampleDir = join(workDir, "uppercase-receipt-hf-sample");
  await copyMinimalExamplePackage(uppercaseReceiptPackageDir);
  const uppercaseSourceReceipt = JSON.parse(
    await readFile(join(uppercaseReceiptPackageDir, "receipts", "consent-001.json"), "utf8"),
  );
  await writeFile(
    join(uppercaseReceiptPackageDir, "receipts", "consent-001-withdrawn.JSON"),
    `${JSON.stringify(
      {
        ...uppercaseSourceReceipt,
        receipt_id: "consent-example-001-withdrawn",
        status: "withdrawn",
        tombstone: {
          created_at: "2026-07-06T00:00:00.000Z",
          previous_status: "active",
          reason_class: "user_withdrawal",
        },
      },
      null,
      2,
    )}\n`,
  );
  const uppercaseReceiptHfSample = runCli(["hf-sample", uppercaseReceiptPackageDir, uppercaseReceiptHfSampleDir]);
  assert(uppercaseReceiptHfSample.status === 1, "hf-sample must fail closed on non-lowercase receipt extensions");
  assert(
    uppercaseReceiptHfSample.stdout.includes(
      "terminal_consent_receipt_present:receipts/consent-001-withdrawn.JSON",
    ),
    "hf-sample should sweep receipts regardless of extension case",
  );

  const strayReceiptPackageDir = join(workDir, "stray-receipt-package");
  const strayReceiptHfSampleDir = join(workDir, "stray-receipt-hf-sample");
  await copyMinimalExamplePackage(strayReceiptPackageDir);
  await writeFile(join(strayReceiptPackageDir, "receipts", "notes.txt"), "stray non-receipt file\n");
  const strayReceiptHfSample = runCli(["hf-sample", strayReceiptPackageDir, strayReceiptHfSampleDir]);
  assert(strayReceiptHfSample.status === 1, "hf-sample must fail closed on unparseable files in receipts/");
  assert(
    strayReceiptHfSample.stdout.includes("consent_receipt_json_invalid:receipts/notes.txt"),
    "hf-sample should report unparseable files in receipts/",
  );

  const outsideWithdrawalPackageDir = join(workDir, "outside-withdrawal-package");
  await copyMinimalExamplePackage(outsideWithdrawalPackageDir);
  const outsideWithdrawal = runCli(
    ["withdraw-consent", join("receipts", "consent-001.json"), join("..", "outside-withdrawal.json")],
    { cwd: outsideWithdrawalPackageDir },
  );
  assert(outsideWithdrawal.status === 1, "withdraw-consent must refuse output outside the receipts directory");
  assert(
    outsideWithdrawal.stdout.includes("withdrawal_output_outside_receipts_directory"),
    "withdraw-consent should explain the receipts-directory requirement",
  );
  let outsideWithdrawalWritten = true;
  try {
    await readFile(join(workDir, "outside-withdrawal.json"));
  } catch {
    outsideWithdrawalWritten = false;
  }
  assert(!outsideWithdrawalWritten, "refused withdrawal must not write the output file");

  // --- package signing ---
  const signingKeyPath = join(workDir, "signing-keys", "od4a-signing-key.pem");
  const keygen = runCli(["keygen", signingKeyPath]);
  assert(keygen.status === 0, "keygen should create an ed25519 signing keypair");
  assert(keygen.stdout.includes("Public key fingerprint: sha256:"), "keygen should print the key fingerprint");
  const privateKeyText = await readFile(signingKeyPath, "utf8");
  assert(privateKeyText.includes("BEGIN PRIVATE KEY"), "keygen should write a PEM private key");
  assert(
    (await readFile(`${signingKeyPath}.pub`, "utf8")).includes("BEGIN PUBLIC KEY"),
    "keygen should write a PEM public key",
  );
  assert(((await stat(signingKeyPath)).mode & 0o777) === 0o600, "private signing keys must be created mode 600");

  const keygenAgain = runCli(["keygen", signingKeyPath]);
  assert(keygenAgain.status === 1, "keygen should refuse to overwrite existing key files");
  assert(
    keygenAgain.stderr.includes("Refusing to overwrite existing key file"),
    "keygen should explain the overwrite refusal",
  );

  const otherSigningKeyPath = join(workDir, "signing-keys", "other-signing-key.pem");
  const otherKeygen = runCli(["keygen", otherSigningKeyPath]);
  assert(otherKeygen.status === 0, "keygen should create a second keypair for mismatch tests");

  const signedPackageDir = join(workDir, "signed-package");
  const signedHfSampleDir = join(workDir, "signed-hf-sample");
  const unsignedHfSampleDir = join(workDir, "unsigned-hf-sample");
  await copyMinimalExamplePackage(signedPackageDir);

  const keygenInPackage = runCli(["keygen", join(signedPackageDir, "keys", "package-key.pem")]);
  assert(keygenInPackage.status === 1, "keygen must refuse to write keys inside a package directory");
  assert(
    keygenInPackage.stderr.includes("inside a package directory"),
    "keygen should explain the package-directory refusal",
  );

  const signWithPackageKey = runCli(["sign", signedPackageDir, "--key", join(signedPackageDir, "package-key.pem")]);
  assert(signWithPackageKey.status === 1, "sign must refuse private keys stored inside the package");
  assert(
    signWithPackageKey.stderr.includes("inside the package"),
    "sign should explain the in-package key refusal",
  );

  await rm(join(signedPackageDir, "signatures", "manifest.sig.json"));
  const unsignedHfSample = runCli(["hf-sample", signedPackageDir, unsignedHfSampleDir]);
  assert(unsignedHfSample.status === 1, "hf-sample must fail closed on unsigned packages");
  assert(
    unsignedHfSample.stdout.includes("package_signature_required"),
    "hf-sample should require a package signature",
  );
  const unsignedPublish = runCli([
    "publish-hf",
    signedPackageDir,
    "--repo",
    "opendata4all/unsigned-package-check",
    "--dry-run",
  ]);
  assert(unsignedPublish.status === 1, "publish-hf must fail closed on unsigned packages");
  assert(
    unsignedPublish.stdout.includes("package_signature_required"),
    "publish-hf should require a package signature",
  );

  const signPackage = runCli(["sign", signedPackageDir, "--key", signingKeyPath]);
  assert(signPackage.status === 0, "sign should write a package signature");
  assert(signPackage.stdout.includes("Consent receipts affirmed: 1"), "sign should affirm listed consent receipts");

  const signedVerify = runCli(["verify-signature", signedPackageDir]);
  assert(signedVerify.status === 0, "verify-signature should pass freshly signed packages");
  assert(
    signedVerify.stdout.includes("Signature verification: passed"),
    "verify-signature should summarize success",
  );

  const pinnedVerify = runCli(["verify-signature", signedPackageDir, "--key", `${signingKeyPath}.pub`]);
  assert(pinnedVerify.status === 0, "verify-signature should accept the matching pinned public key");

  const mismatchedVerify = runCli(["verify-signature", signedPackageDir, "--key", `${otherSigningKeyPath}.pub`]);
  assert(mismatchedVerify.status === 1, "verify-signature must reject a mismatched pinned public key");
  assert(
    mismatchedVerify.stdout.includes("package_signature_key_mismatch:signatures/manifest.sig.json"),
    "verify-signature should report pinned-key mismatches",
  );

  const signingFingerprintMatch = keygen.stdout.match(/Public key fingerprint: (sha256:[0-9a-f]{64})/);
  assert(signingFingerprintMatch, "keygen should print a parseable public key fingerprint");
  const otherFingerprintMatch = otherKeygen.stdout.match(/Public key fingerprint: (sha256:[0-9a-f]{64})/);
  assert(otherFingerprintMatch, "second keygen should print a parseable public key fingerprint");

  const trustedKeysPath = join(workDir, "trusted-keys.txt");
  await writeFile(
    trustedKeysPath,
    `# pinned od4a signing keys\n\n${signingFingerprintMatch[1]}\n`,
  );
  const trustedVerify = runCli(["verify-signature", signedPackageDir, "--trusted-keys", trustedKeysPath]);
  assert(trustedVerify.status === 0, "verify-signature should accept signers pinned in a trusted-keys file");

  const untrustedKeysPath = join(workDir, "untrusted-keys.txt");
  await writeFile(untrustedKeysPath, `${otherFingerprintMatch[1]}\n`);
  const untrustedVerify = runCli(["verify-signature", signedPackageDir, "--trusted-keys", untrustedKeysPath]);
  assert(untrustedVerify.status === 1, "verify-signature must reject signers absent from the trusted-keys file");
  assert(
    untrustedVerify.stdout.includes("package_signature_key_not_trusted:signatures/manifest.sig.json"),
    "verify-signature should report untrusted signer fingerprints",
  );

  const emptyTrustedKeysPath = join(workDir, "empty-trusted-keys.txt");
  await writeFile(emptyTrustedKeysPath, "# no pins yet\n\n");
  const emptyTrustedVerify = runCli(["verify-signature", signedPackageDir, "--trusted-keys", emptyTrustedKeysPath]);
  assert(emptyTrustedVerify.status === 1, "verify-signature must fail closed on trusted-keys files that pin nothing");
  assert(
    emptyTrustedVerify.stderr.includes("No trusted key fingerprints found"),
    "verify-signature should explain empty trusted-keys files",
  );

  const malformedTrustedKeysPath = join(workDir, "malformed-trusted-keys.txt");
  await writeFile(malformedTrustedKeysPath, "sha256:nothex\n");
  const malformedTrustedVerify = runCli([
    "verify-signature",
    signedPackageDir,
    "--trusted-keys",
    malformedTrustedKeysPath,
  ]);
  assert(malformedTrustedVerify.status === 1, "verify-signature must fail closed on malformed trusted-keys entries");
  assert(
    malformedTrustedVerify.stderr.includes("Invalid trusted-keys entry on line 1"),
    "verify-signature should identify malformed trusted-keys lines",
  );

  const signedHfSample = runCli(["hf-sample", signedPackageDir, signedHfSampleDir]);
  assert(signedHfSample.status === 0, "hf-sample should accept signed public-safe packages");
  assert(
    (await readFile(join(signedHfSampleDir, "signatures", "manifest.sig.json"), "utf8")) ===
      (await readFile(join(signedPackageDir, "signatures", "manifest.sig.json"), "utf8")),
    "hf-sample should copy the package signature into the dataset directory",
  );

  // Editing a receipt after signing must invalidate the signature even though
  // the manifest (which only lists receipt paths) is unchanged — this is the
  // consent-affirmation property the signature exists to provide.
  const tamperedReceiptPackageDir = join(workDir, "tampered-receipt-package");
  const tamperedReceiptHfSampleDir = join(workDir, "tampered-receipt-hf-sample");
  await copyMinimalExamplePackage(tamperedReceiptPackageDir);
  const tamperedReceiptPath = join(tamperedReceiptPackageDir, "receipts", "consent-001.json");
  await writeFile(
    tamperedReceiptPath,
    `${JSON.stringify(JSON.parse(await readFile(tamperedReceiptPath, "utf8")), null, 4)}\n`,
  );
  const tamperedReceiptHfSample = runCli(["hf-sample", tamperedReceiptPackageDir, tamperedReceiptHfSampleDir]);
  assert(tamperedReceiptHfSample.status === 1, "hf-sample must fail closed when a signed receipt is edited");
  assert(
    tamperedReceiptHfSample.stdout.includes("package_signature_receipt_hash_mismatch:receipts/consent-001.json"),
    "hf-sample should report receipts edited after signing",
  );

  const tamperedSignaturePackageDir = join(workDir, "tampered-signature-package");
  const tamperedSignatureHfSampleDir = join(workDir, "tampered-signature-hf-sample");
  await copyMinimalExamplePackage(tamperedSignaturePackageDir);
  const tamperedSignaturePath = join(tamperedSignaturePackageDir, "signatures", "manifest.sig.json");
  const tamperedSignatureFile = JSON.parse(await readFile(tamperedSignaturePath, "utf8"));
  const tamperedSignatureBytes = Buffer.from(tamperedSignatureFile.signature, "base64");
  tamperedSignatureBytes[0] ^= 0xff;
  tamperedSignatureFile.signature = tamperedSignatureBytes.toString("base64");
  await writeFile(tamperedSignaturePath, `${JSON.stringify(tamperedSignatureFile, null, 2)}\n`);
  const tamperedSignatureHfSample = runCli(["hf-sample", tamperedSignaturePackageDir, tamperedSignatureHfSampleDir]);
  assert(tamperedSignatureHfSample.status === 1, "hf-sample must fail closed on corrupted signatures");
  assert(
    tamperedSignatureHfSample.stdout.includes("package_signature_invalid:signatures/manifest.sig.json"),
    "hf-sample should report cryptographically invalid signatures",
  );

  const tamperedManifestPackageDir = join(workDir, "tampered-manifest-package");
  const tamperedManifestHfSampleDir = join(workDir, "tampered-manifest-hf-sample");
  await copyMinimalExamplePackage(tamperedManifestPackageDir);
  const tamperedManifestPath = join(tamperedManifestPackageDir, "metadata", "manifest.json");
  const tamperedManifest = JSON.parse(await readFile(tamperedManifestPath, "utf8"));
  tamperedManifest.version = "0.1.1";
  await writeFile(tamperedManifestPath, `${JSON.stringify(tamperedManifest, null, 2)}\n`);
  const tamperedManifestHfSample = runCli(["hf-sample", tamperedManifestPackageDir, tamperedManifestHfSampleDir]);
  assert(tamperedManifestHfSample.status === 1, "hf-sample must fail closed when the manifest changes after signing");
  assert(
    tamperedManifestHfSample.stdout.includes("package_signature_manifest_hash_mismatch:signatures/manifest.sig.json"),
    "hf-sample should report manifests edited after signing",
  );

  const straySignaturePackageDir = join(workDir, "stray-signature-package");
  const straySignatureHfSampleDir = join(workDir, "stray-signature-hf-sample");
  await copyMinimalExamplePackage(straySignaturePackageDir);
  await writeFile(join(straySignaturePackageDir, "signatures", "junk.txt"), "not a signature\n");
  const straySignatureHfSample = runCli(["hf-sample", straySignaturePackageDir, straySignatureHfSampleDir]);
  assert(straySignatureHfSample.status === 1, "hf-sample must fail closed on unexpected files in signatures/");
  assert(
    straySignatureHfSample.stdout.includes("package_signature_json_invalid:signatures/junk.txt"),
    "hf-sample should report unparseable files in signatures/",
  );

  // --- guided consent activation: draft -> activate -> re-sign -> gates ---
  const activatePackageDir = join(workDir, "activate-consent-package");
  const activateHfSampleDir = join(workDir, "activate-consent-hf-sample");
  await copyMinimalExamplePackage(activatePackageDir);
  const activateReceiptPath = join(activatePackageDir, "receipts", "consent-001.json");

  const activateDraft = runCli(["consent-draft", activatePackageDir, activateReceiptPath]);
  assert(activateDraft.status === 0, "consent-draft should regenerate a draft over the listed receipt path");

  const activateWithoutPath = runCli(["activate-consent", activateReceiptPath, activatePackageDir]);
  assert(activateWithoutPath.status === 1, "activate-consent must require an actionable withdrawal path");
  assert(
    activateWithoutPath.stderr.includes("actionable withdrawal path"),
    "activate-consent should explain the withdrawal-path requirement",
  );

  const activate = runCli([
    "activate-consent",
    activateReceiptPath,
    activatePackageDir,
    "--withdrawal-email",
    "privacy@example.invalid",
  ]);
  assert(activate.status === 0, "activate-consent should activate a bound draft receipt");
  assert(activate.stdout.includes("Status: active"), "activate-consent should summarize the activated status");
  assert(
    activate.stdout.includes("Re-sign the package"),
    "activate-consent should remind the user that signatures cover receipt bytes",
  );
  const activatedReceipt = JSON.parse(await readFile(activateReceiptPath, "utf8"));
  assert(activatedReceipt.status === "active", "activated receipt should have active status");
  assert(
    activatedReceipt.withdrawal.email === "privacy@example.invalid",
    "activated receipt should carry the provided withdrawal path",
  );

  const activateValidation = runCli(["validate-consent", activateReceiptPath, activatePackageDir]);
  assert(activateValidation.status === 0, "activated receipts should pass consent validation against the package");

  const activateAgain = runCli([
    "activate-consent",
    activateReceiptPath,
    activatePackageDir,
    "--withdrawal-email",
    "privacy@example.invalid",
  ]);
  assert(activateAgain.status === 1, "activate-consent must refuse receipts that are not drafts");
  assert(
    activateAgain.stdout.includes("draft_status_required_for_activation"),
    "activate-consent should report non-draft receipts",
  );

  const activateSign = runCli(["sign", activatePackageDir, "--key", signingKeyPath]);
  assert(activateSign.status === 0, "sign should succeed after consent activation");
  const activateHfSample = runCli(["hf-sample", activatePackageDir, activateHfSampleDir]);
  assert(
    activateHfSample.status === 0,
    "hf-sample should accept a package after the draft -> activate -> re-sign flow",
  );

  const tierMismatchPackageDir = join(workDir, "activate-tier-mismatch-package");
  await copyMinimalExamplePackage(tierMismatchPackageDir);
  const tierMismatchReceiptPath = join(tierMismatchPackageDir, "receipts", "consent-001.json");
  const tierMismatchDraft = runCli(["consent-draft", tierMismatchPackageDir, tierMismatchReceiptPath]);
  assert(tierMismatchDraft.status === 0, "consent-draft should write the tier-mismatch test draft");
  const tierMismatchReceipt = JSON.parse(await readFile(tierMismatchReceiptPath, "utf8"));
  tierMismatchReceipt.release_tier = "controlled_research";
  await writeFile(tierMismatchReceiptPath, `${JSON.stringify(tierMismatchReceipt, null, 2)}\n`);
  const tierMismatchActivate = runCli([
    "activate-consent",
    tierMismatchReceiptPath,
    tierMismatchPackageDir,
    "--withdrawal-email",
    "privacy@example.invalid",
  ]);
  assert(tierMismatchActivate.status === 1, "activate-consent must refuse drafts whose release tier drifted");
  assert(
    tierMismatchActivate.stdout.includes("release_tier_mismatch_regenerate_draft"),
    "activate-consent should tell the user to regenerate mismatched drafts",
  );

  const privateTranscriptPath = "/Users/example/.codex/private/transcript.jsonl";
  const privateEnvValue = "synthetic-openai-env-canary";
  const codexImport = runCli(["import-codex-hook", codexHookFixturePath, codexPackageDir]);
  assert(codexImport.status === 0, "import-codex-hook command should succeed");
  const codexEventText = await readFile(join(codexPackageDir, "data", "jsonl", "events.jsonl"), "utf8");
  const codexEvents = codexEventText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert(codexEvents.length === 3, "import-codex-hook should normalize message and tool hook records");
  assertEventTypesRegistered("Codex hook importer", codexEvents, registeredEventTypes);
  assert(
    new Set(codexEvents.map((event) => event.event_id)).size === codexEvents.length,
    "duplicate Codex hook records should still produce unique event IDs",
  );
  assert(
    codexEvents.every((event) => event.source.adapter_name === "od4a-codex-hook"),
    "Codex hook events should identify the source adapter",
  );
  assert(
    codexEvents.every((event) => event.source.capture_method === "documented_hook"),
    "Codex hook events should use documented_hook capture method",
  );
  assert(codexEvents[0].actor.type === "user", "Codex prompt hooks should map to user actor type");
  assert(codexEvents[1].actor.type === "tool", "Codex tool hooks should map to tool actor type");
  assert(codexEvents[1].data.command === "npm run validate", "Codex tool hooks should preserve scoped command text");
  for (const excludedValue of [privateTranscriptPath, privateEnvValue, "/Users/example/private/repo"]) {
    assert(!codexEventText.includes(excludedValue), "Codex hook import should not copy private hook metadata");
  }
  const codexScan = runCli(["scan", codexPackageDir]);
  assert(codexScan.status === 0, "scan should accept normalized Codex hook events");
  const codexDerivedTables = runCli(["derive-tables", codexPackageDir, codexDerivedTablesDir]);
  assert(codexDerivedTables.status === 0, "derive-tables should accept command-bearing Codex hook events");
  const codexDerivedEventText = await readFile(join(codexDerivedTablesDir, "events.jsonl"), "utf8");
  const codexDerivedRows = codexDerivedEventText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert(codexDerivedRows.length === codexEvents.length, "derive-tables should preserve Codex hook row count");
  assert(
    codexDerivedRows.some(
      (row) => row.data_kind === "tool_event" && row.actor_type === "tool" && row.has_tool_command === true,
    ),
    "derive-tables should project command-bearing tool metadata",
  );
  assert(
    codexDerivedRows.every((row) => !("command" in row)),
    "derive-tables should not include command fields for command-bearing rows",
  );
  assert(!codexDerivedEventText.includes("npm run validate"), "derived tables must not include tool command text");
  assert(!codexDerivedTables.stdout.includes("npm run validate"), "derive-tables output must not echo tool command text");

  const privateClaudeTranscriptPath = "/Users/example/.claude/private/transcript.jsonl";
  const privateClaudeEnvValue = "synthetic-anthropic-env-canary";
  const privateClaudePath = "/Users/example/private/claude-repo";
  const claudeImport = runCli(["import-claude-code-hook", claudeCodeHookFixturePath, claudePackageDir]);
  assert(claudeImport.status === 0, "import-claude-code-hook command should succeed");
  const claudeEventText = await readFile(join(claudePackageDir, "data", "jsonl", "events.jsonl"), "utf8");
  const claudeEvents = claudeEventText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert(claudeEvents.length === 3, "import-claude-code-hook should normalize message and tool hook records");
  const claudeEventValidation = runCli(["validate-events", claudePackageDir]);
  assert(claudeEventValidation.status === 0, "adapter-imported events should pass envelope validation");
  assertEventTypesRegistered("Claude Code hook importer", claudeEvents, registeredEventTypes);
  assert(
    new Set(claudeEvents.map((event) => event.event_id)).size === claudeEvents.length,
    "duplicate Claude Code hook records should still produce unique event IDs",
  );
  assert(
    claudeEvents.every((event) => event.source.adapter_name === "od4a-claude-code-hook"),
    "Claude Code hook events should identify the source adapter",
  );
  assert(
    claudeEvents.every((event) => event.source.capture_method === "documented_hook"),
    "Claude Code hook events should use documented_hook capture method",
  );
  assert(claudeEvents[0].actor.type === "user", "Claude Code prompt hooks should map to user actor type");
  assert(claudeEvents[1].actor.type === "tool", "Claude Code tool hooks should map to tool actor type");
  assert(
    claudeEvents[1].data.command === "npm run validate",
    "Claude Code tool hooks should preserve scoped command text",
  );
  for (const excludedValue of [
    privateClaudeTranscriptPath,
    privateClaudeEnvValue,
    privateClaudePath,
    "/Users/example/private/secret.ts",
  ]) {
    assert(!claudeEventText.includes(excludedValue), "Claude Code hook import should not copy private hook metadata");
  }
  const claudeScan = runCli(["scan", claudePackageDir]);
  assert(claudeScan.status === 0, "scan should accept normalized Claude Code hook events");

  const codexReimport = runCli(["import-codex-hook", codexHookFixturePath, codexPackageDir]);
  assert(codexReimport.status === 1, "import-codex-hook should refuse to overwrite an existing canonical JSONL");
  assert(
    codexReimport.stderr.includes("Refusing to overwrite existing canonical JSONL"),
    "import-codex-hook should explain canonical JSONL overwrite refusal",
  );
  assert(
    (await readFile(join(codexPackageDir, "data", "jsonl", "events.jsonl"), "utf8")) === codexEventText,
    "rejected codex hook re-import must preserve existing canonical JSONL bytes",
  );

  const claudeReimport = runCli(["import-claude-code-hook", claudeCodeHookFixturePath, claudePackageDir]);
  assert(claudeReimport.status === 1, "import-claude-code-hook should refuse to overwrite an existing canonical JSONL");
  assert(
    claudeReimport.stderr.includes("Refusing to overwrite existing canonical JSONL"),
    "import-claude-code-hook should explain canonical JSONL overwrite refusal",
  );
  assert(
    (await readFile(join(claudePackageDir, "data", "jsonl", "events.jsonl"), "utf8")) === claudeEventText,
    "rejected claude hook re-import must preserve existing canonical JSONL bytes",
  );

  // Hook adapters must fail closed on missing timestamps instead of stamping
  // wall-clock import time, mirroring the OpenAI adapter regression above.
  const missingTimestampHookFixturePath = join(workDir, "missing-timestamp-hook.jsonl");
  await writeFile(
    missingTimestampHookFixturePath,
    `${JSON.stringify({
      hook_event_name: "UserPromptSubmit",
      session_id: "hook-session-timestampless",
      prompt: "No timestamp on this hook record.",
    })}\n`,
  );
  for (const adapterCommand of ["import-codex-hook", "import-claude-code-hook"]) {
    const missingTimestampHookImport = runCli([
      adapterCommand,
      missingTimestampHookFixturePath,
      join(workDir, `${adapterCommand}-missing-timestamp-package`),
    ]);
    assert(
      missingTimestampHookImport.status === 1,
      `${adapterCommand} should fail closed on records without timestamps`,
    );
    assert(
      missingTimestampHookImport.stderr.includes("Missing or unparseable timestamp on line 1"),
      `${adapterCommand} should identify the record missing a timestamp`,
    );
  }

  // Ambiguous timestamps must fail closed rather than record a guessed
  // instant: locale-dependent strings, timezone-less strings, impossible
  // calendar dates, and epoch values outside the unambiguous 2000-2100
  // seconds/milliseconds windows.
  for (const [label, rawTimestamp] of [
    ["locale-string", '"05/04/2026"'],
    ["timezone-less", '"2026-07-06T12:00:00"'],
    ["impossible-date", '"2026-02-30T12:00:00Z"'],
    ["unit-ambiguous-number", "10000000000"],
  ]) {
    const ambiguousFixturePath = join(workDir, `ambiguous-timestamp-${label}.jsonl`);
    await writeFile(
      ambiguousFixturePath,
      `{"hook_event_name":"UserPromptSubmit","session_id":"ambiguous-${label}","timestamp":${rawTimestamp},"prompt":"Ambiguous timestamp record."}\n`,
    );
    const ambiguousImport = runCli([
      "import-codex-hook",
      ambiguousFixturePath,
      join(workDir, `ambiguous-timestamp-${label}-package`),
    ]);
    assert(ambiguousImport.status === 1, `import-codex-hook should fail closed on ${label} timestamps`);
    assert(
      ambiguousImport.stderr.includes("Missing or unparseable timestamp on line 1"),
      `import-codex-hook should not guess ${label} timestamps`,
    );
  }

  // Real Codex `notify` payload shape (agent-turn-complete with kebab-case
  // fields, per codex-rs/hooks/src/legacy_notify.rs) plus a wrapper-added
  // timestamp. One turn record maps to one event per message.
  const codexNotifyPackageDir = join(workDir, "codex-notify-package");
  const codexNotifyImport = runCli(["import-codex-hook", codexNotifyFixturePath, codexNotifyPackageDir]);
  assert(codexNotifyImport.status === 0, "import-codex-hook should accept real agent-turn-complete notify payloads");
  const codexNotifyEventText = await readFile(join(codexNotifyPackageDir, "data", "jsonl", "events.jsonl"), "utf8");
  const codexNotifyEvents = codexNotifyEventText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert(codexNotifyEvents.length === 2, "agent-turn-complete should map input and assistant messages to events");
  assert(
    codexNotifyEvents[0].actor.type === "user" &&
      codexNotifyEvents[0].data.parts[0].text === "Summarize the validation suite.",
    "notify input-messages should map to user message events",
  );
  assert(
    codexNotifyEvents[1].actor.type === "assistant" &&
      codexNotifyEvents[1].data.parts[0].text === "The suite runs seven repository checks locally.",
    "notify last-assistant-message should map to an assistant message event",
  );
  assert(
    codexNotifyEvents.every((event) => event.conversation_id === "codex-thread-001" && event.turn_id === "turn-001"),
    "notify kebab-case thread-id/turn-id should map to conversation and turn IDs",
  );
  assert(
    codexNotifyEvents.every((event) => event.data.hook_event_name === "agent-turn-complete"),
    "notify events should record the agent-turn-complete hook name",
  );
  assert(
    new Set(codexNotifyEvents.map((event) => event.event_id)).size === codexNotifyEvents.length,
    "notify-derived events should have unique event IDs",
  );
  assert(
    !codexNotifyEventText.includes("/Users/example/private/codex-repo") && !codexNotifyEventText.includes("codex-cli"),
    "notify cwd and client metadata must not survive import",
  );
  const codexNotifyValidation = runCli(["validate-events", codexNotifyPackageDir]);
  assert(codexNotifyValidation.status === 0, "notify-derived events should pass envelope validation");

  // Real Claude Code hook payload shapes as documented (session_id,
  // prompt_id, transcript_path, cwd, permission_mode, effort, tool_input,
  // tool_response) with wrapper-added timestamps. Private metadata and tool
  // input/response content must not survive the allowlist.
  const claudeRealFixturePath = join(workDir, "claude-real-hooks.jsonl");
  const claudeRealPrivateValues = [
    "/Users/example/.claude/projects/private/transcript.jsonl",
    "/Users/example/private/claude-project",
    "/Users/example/private/claude-project/src/auth.ts",
    "const oldSecretImplementation = true;",
    "const newSecretImplementation = false;",
    "PASS: all 12 private tests passed",
    "prompt-0000-1111",
  ];
  const claudeRealRecords = [
    {
      session_id: "claude-real-001",
      prompt_id: "prompt-0000-1111",
      transcript_path: "/Users/example/.claude/projects/private/transcript.jsonl",
      cwd: "/Users/example/private/claude-project",
      permission_mode: "default",
      hook_event_name: "UserPromptSubmit",
      prompt: "Fix the login test.",
      timestamp: "2026-06-30T12:00:00.000Z",
    },
    {
      session_id: "claude-real-001",
      prompt_id: "prompt-0000-1111",
      transcript_path: "/Users/example/.claude/projects/private/transcript.jsonl",
      cwd: "/Users/example/private/claude-project",
      permission_mode: "default",
      effort: { level: "medium" },
      hook_event_name: "PreToolUse",
      tool_name: "Edit",
      tool_input: {
        file_path: "/Users/example/private/claude-project/src/auth.ts",
        old_string: "const oldSecretImplementation = true;",
        new_string: "const newSecretImplementation = false;",
      },
      timestamp: "2026-06-30T12:01:00.000Z",
    },
    {
      session_id: "claude-real-001",
      prompt_id: "prompt-0000-1111",
      transcript_path: "/Users/example/.claude/projects/private/transcript.jsonl",
      cwd: "/Users/example/private/claude-project",
      permission_mode: "default",
      effort: { level: "medium" },
      hook_event_name: "PostToolUse",
      tool_name: "Bash",
      tool_input: { command: "npm test" },
      tool_response: "PASS: all 12 private tests passed",
      timestamp: "2026-06-30T12:02:00.000Z",
    },
    {
      session_id: "claude-real-001",
      transcript_path: "/Users/example/.claude/projects/private/transcript.jsonl",
      cwd: "/Users/example/private/claude-project",
      hook_event_name: "Notification",
      notification_type: "permission_prompt",
      message: "Allow Claude to run Bash command?",
      timestamp: "2026-06-30T12:03:00.000Z",
    },
  ];
  await writeFile(claudeRealFixturePath, `${claudeRealRecords.map((record) => JSON.stringify(record)).join("\n")}\n`);
  const claudeRealPackageDir = join(workDir, "claude-real-package");
  const claudeRealImport = runCli(["import-claude-code-hook", claudeRealFixturePath, claudeRealPackageDir]);
  assert(claudeRealImport.status === 0, "import-claude-code-hook should accept documented hook payload shapes");
  const claudeRealEventText = await readFile(join(claudeRealPackageDir, "data", "jsonl", "events.jsonl"), "utf8");
  const claudeRealEvents = claudeRealEventText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert(claudeRealEvents.length === 4, "documented hook payloads should map to one event each");
  assert(
    claudeRealEvents[0].actor.type === "user" && claudeRealEvents[0].data.parts[0].text === "Fix the login test.",
    "UserPromptSubmit should map to a user message event",
  );
  assert(
    claudeRealEvents[1].actor.type === "tool" &&
      claudeRealEvents[1].data.hook_event_name === "PreToolUse" &&
      !("command" in claudeRealEvents[1].data),
    "Edit PreToolUse should map to a tool event without command text",
  );
  assert(
    claudeRealEvents[2].data.command === "npm test",
    "Bash PostToolUse should keep the scoped command text",
  );
  assert(
    claudeRealEvents[3].data.hook_event_name === "Notification",
    "Notification payloads should preserve their hook event name for review",
  );
  assert(
    claudeRealEvents[3].actor.type === "system" && claudeRealEvents[3].actor.role === "system",
    "Notification payloads carry harness UI copy and must map to the system actor, not the donor",
  );
  assertNoRawValues(
    claudeRealEventText,
    claudeRealPrivateValues,
    "documented private hook metadata (transcript, cwd, prompt_id, tool input/response) must not survive import",
  );
  const claudeRealValidation = runCli(["validate-events", claudeRealPackageDir]);
  assert(claudeRealValidation.status === 0, "documented hook payload events should pass envelope validation");

  // A real Stop payload has no message or tool content; the import must fail
  // closed rather than fabricate an event or skip the record silently.
  const claudeStopFixturePath = join(workDir, "claude-stop-hook.jsonl");
  await writeFile(
    claudeStopFixturePath,
    `${JSON.stringify({
      session_id: "claude-real-001",
      prompt_id: "prompt-0000-1111",
      transcript_path: "/Users/example/.claude/projects/private/transcript.jsonl",
      cwd: "/Users/example/private/claude-project",
      permission_mode: "default",
      hook_event_name: "Stop",
      timestamp: "2026-06-30T12:04:00.000Z",
    })}\n`,
  );
  const claudeStopImport = runCli([
    "import-claude-code-hook",
    claudeStopFixturePath,
    join(workDir, "claude-stop-package"),
  ]);
  assert(claudeStopImport.status === 1, "Stop hook payloads should fail the import closed");
  assert(
    claudeStopImport.stderr.includes("No importable Claude Code hook message or tool event on line 1"),
    "Stop hook payloads should be reported as non-importable",
  );

  const redactRawSecret = ["sk", "synthetic", "redact", "canary", "0000000000000000000000000000"].join("-");
  const redactRawPrompt = `Prompt text carrying a redaction canary ${redactRawSecret}.`;
  const redactRawToolCommand = [
    "curl",
    "https://example.invalid/private/redact?case=1",
    "-H",
    `"Authorization: Bearer ${redactRawSecret}"`,
  ].join(" ");
  const redactRawEmail = "synthetic.redact@example.invalid";
  const redactRawUnicodeEmail = "synthetic.red\u0430ct@example.invalid";
  const redactRawPath = "/Users/example/redact-canary-note.txt";
  const redactRawIp = "192.0.2.44";
  const redactRawStandaloneText = "Standalone raw text canary that should not survive redaction.";
  const redactRawObjectKey = "synthetic.raw.key@example.invalid";
  const redactRawNote = "Raw note sentinel outside the allowlist.";
  const redactRawBlob = "Raw blob sentinel outside the allowlist.";
  const redactRawAuthor = "Raw author sentinel outside the allowlist.";
  const redactRawBodyMarkdown = "Raw body markdown sentinel outside the allowlist.";
  const redactRawArrayString = "Raw array string sentinel outside the allowlist.";
  const redactRawNestedNote = "Raw nested note sentinel outside the allowlist.";
  const redactRawPayloadCommand = "cat /Users/example/private/redact-secret.txt";
  const redactRawBase64 = "c3ludGhldGljLXJlZGFjdC1zZWNyZXQtY2FuYXJ5";
  const redactRawHex = "73796e746865746963726564616374736563726574";
  const redactRawSplitA = "sk-synthetic-redact-split-";
  const redactRawSplitB = "0000000000000000000000000000";
  const redactRawPhoneNumber = "15555550123";
  const redactRawLatitude = "37.774929";
  const redactRawLongitude = "-122.419416";
  const redactRawMetadata = "Raw provenance metadata sentinel.";
  const redactRawMultiline = "Raw multiline sentinel line one\nline two";
  const redactRawZeroWidth = "raw-zero\u200bwidth-sentinel";
  const redactRawEnvelopeEncoded = "73796e746865746963726564616374656e76656c6f7065";
  const redactRawActorRole = "johnsmith1985";
  const redactRawConsentScope = "patient-mrn-4471902";
  const redactRawClientToken = "acme-clientname";
  const redactRawUnknownHarness = "unknown-harness";
  const redactRawRedactionClass = "johnsmith-ssn-123456";
  const redactRawRedactionDetector = "patient-mrn-99887";
  const redactRawValues = [
    redactRawSecret,
    redactRawPrompt,
    redactRawToolCommand,
    redactRawEmail,
    redactRawUnicodeEmail,
    redactRawPath,
    redactRawIp,
    redactRawStandaloneText,
    redactRawObjectKey,
    redactRawNote,
    redactRawBlob,
    redactRawAuthor,
    redactRawBodyMarkdown,
    redactRawArrayString,
    redactRawNestedNote,
    redactRawPayloadCommand,
    redactRawBase64,
    redactRawHex,
    redactRawSplitA,
    redactRawSplitB,
    redactRawPhoneNumber,
    redactRawLatitude,
    redactRawLongitude,
    redactRawMetadata,
    redactRawMultiline,
    redactRawZeroWidth,
    redactRawEnvelopeEncoded,
    redactRawActorRole,
    redactRawConsentScope,
    redactRawClientToken,
    redactRawUnknownHarness,
    redactRawRedactionClass,
    redactRawRedactionDetector,
  ];
  const redactBaseEvent = ({ eventId, sequence, source = {}, actor = {}, consent = {}, risk = {}, provenance = {}, data = {}, extra = {} }) => ({
    schema_version: "0.1.0",
    event_id: eventId,
    event_type: "org.opendata4all.message.created",
    event_time: "2026-07-01T00:00:00Z",
    source: {
      harness: "manual_fixture",
      harness_kind: "synthetic_redaction_test",
      adapter_name: "od4a-cli-redact-test",
      adapter_version: "0.1.0",
      capture_method: "manual_import",
      ...source,
    },
    conversation_id: "conv_allowlist_shared",
    turn_id: `turn_allowlist_${sequence}`,
    sequence,
    actor: {
      type: "user",
      role: "user",
      pseudonymous_id: "synthetic_redact_user",
      ...actor,
    },
    consent: {
      status: "unknown",
      scope: ["local_preview"],
      receipt_id: "pending",
      policy_version: "example-notice-0.1.0",
      ...consent,
    },
    risk: {
      severity: "none",
      labels: [],
      score: 0,
      ...risk,
    },
    redactions: [],
    provenance: {
      raw_source_hash: `sha256:${String(sequence + 1).repeat(64).slice(0, 64)}`,
      normalization_run_id: "run_redact_cli_check",
      trust_level: "user_supplied",
      ...provenance,
    },
    data: {
      kind: "message",
      content_release_level: "raw_local_review",
      ...data,
    },
    ...extra,
  });
  const redactCleanEvent = redactBaseEvent({
    eventId: "evt_allowlist_clean_001",
    sequence: 0,
    extra: {
      redactions: [
        {
          target: "/data/parts/0/text",
          class: redactRawRedactionClass,
          action: "mask",
          detector: redactRawRedactionDetector,
        },
      ],
    },
    data: {
      parts: [
        {
          type: "text",
          text: redactRawPrompt,
        },
      ],
    },
  });
  const redactHostileDroppedEvent = redactBaseEvent({
    eventId: "evt_allowlist_hostile_dropped_001",
    sequence: 1,
    data: {
      [redactRawObjectKey]: "raw key value is dropped with the data object",
      note: redactRawNote,
      blob: redactRawBlob,
      author: redactRawAuthor,
      body_markdown: redactRawBodyMarkdown,
      array_values: [redactRawArrayString],
      data: {
        note: redactRawNestedNote,
      },
      payload: {
        command: {
          value: redactRawPayloadCommand,
        },
      },
      encoded_base64: redactRawBase64,
      encoded_hex: redactRawHex,
      split_a: redactRawSplitA,
      split_b: redactRawSplitB,
      unicode_email: redactRawUnicodeEmail,
      phone_number: Number(redactRawPhoneNumber),
      latitude: Number(redactRawLatitude),
      longitude: Number(redactRawLongitude),
      multiline: redactRawMultiline,
      zero_width: redactRawZeroWidth,
      parts: [
        {
          type: "tool_call",
          text: redactRawStandaloneText,
          tool_name: "shell",
          args: {
            path: redactRawPath,
            ip: redactRawIp,
          },
        },
      ],
      command: redactRawToolCommand,
    },
    provenance: {
      metadata_note: redactRawMetadata,
    },
    extra: {
      trace: {
        trace_id: "trace-raw-infra-id",
      },
      extensions: {
        raw_note: redactRawMetadata,
      },
    },
  });
  const redactEnvelopeSecretEvent = redactBaseEvent({
    eventId: "evt_allowlist_envelope_secret_001",
    sequence: 2,
    source: {
      adapter_name: redactRawSecret,
    },
  });
  const redactEnvelopeEncodedEvent = redactBaseEvent({
    eventId: "evt_allowlist_envelope_encoded_001",
    sequence: 3,
    source: {
      adapter_name: redactRawEnvelopeEncoded,
    },
  });
  const redactActorRoleTokenEvent = redactBaseEvent({
    eventId: "evt_allowlist_actor_role_token_001",
    sequence: 4,
    actor: {
      role: redactRawActorRole,
    },
  });
  const redactConsentScopeTokenEvent = redactBaseEvent({
    eventId: "evt_allowlist_consent_scope_token_001",
    sequence: 5,
    consent: {
      scope: ["local_preview", redactRawConsentScope],
    },
  });
  const redactClientTokenEvent = redactBaseEvent({
    eventId: "evt_allowlist_client_token_001",
    sequence: 6,
    source: {
      adapter_name: redactRawClientToken,
    },
    consent: {
      receipt_id: redactRawClientToken,
    },
  });
  const redactUnknownHarnessEvent = redactBaseEvent({
    eventId: "evt_allowlist_unknown_harness_001",
    sequence: 7,
    source: {
      harness: redactRawUnknownHarness,
    },
  });
  const redactHugeSequenceEvent = redactBaseEvent({
    eventId: "evt_allowlist_huge_sequence_001",
    sequence: Number(redactRawPhoneNumber),
  });
  const redactLooseTimestampEvent = {
    ...redactBaseEvent({
      eventId: "evt_allowlist_loose_timestamp_001",
      sequence: 8,
    }),
    event_time: "2024",
  };
  const redactSourceEvents = [
    redactCleanEvent,
    redactHostileDroppedEvent,
    redactEnvelopeSecretEvent,
    redactEnvelopeEncodedEvent,
    redactActorRoleTokenEvent,
    redactConsentScopeTokenEvent,
    redactClientTokenEvent,
    redactUnknownHarnessEvent,
    redactHugeSequenceEvent,
    redactLooseTimestampEvent,
  ];

  const redactCleanInit = runCli(["init", redactCleanPackageDir]);
  assert(redactCleanInit.status === 0, "clean redact package init should succeed");
  await writeFile(
    join(redactCleanPackageDir, "data", "jsonl", "events.jsonl"),
    `${JSON.stringify(redactCleanEvent)}\n`,
  );
  const redactClean = runCli(["redact", redactCleanPackageDir, redactCleanOutputDir]);
  assert(redactClean.status === 0, "redact should exit 0 when no records are suppressed");
  assert(redactClean.stdout.includes("Records suppressed: 0"), "clean redact should report zero suppressions");
  assertNoRawValues(redactClean.stdout, redactRawValues, "clean redact command output must not echo raw values");
  const redactCleanText = await readFile(join(redactCleanOutputDir, "data", "jsonl", "events.jsonl"), "utf8");
  assertNoRawValues(redactCleanText, redactRawValues, "clean redacted JSONL must not include raw canary values");
  const redactCleanRows = redactCleanText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert(redactCleanRows.length === 1, "clean redact should keep the clean structural control record");
  assert(/^sha256:[a-f0-9]{64}$/.test(redactCleanRows[0].event_id), "redact should salt-hash event_id");
  assert(/^sha256:[a-f0-9]{64}$/.test(redactCleanRows[0].conversation_id), "redact should salt-hash conversation_id");
  assert(/^sha256:[a-f0-9]{64}$/.test(redactCleanRows[0].turn_id), "redact should salt-hash turn_id");
  assert(
    /^sha256:[a-f0-9]{64}$/.test(redactCleanRows[0].actor.pseudonymous_id),
    "redact should salt-hash actor pseudonymous IDs",
  );
  assert(/^sha256:[a-f0-9]{64}$/.test(redactCleanRows[0].consent.receipt_id), "redact should salt-hash consent receipt IDs");
  assert(redactCleanRows[0].event_id !== redactCleanEvent.event_id, "hashed event_id must not equal raw event_id");
  assert(redactCleanRows[0].consent.receipt_id !== redactCleanEvent.consent.receipt_id, "hashed receipt IDs must not equal raw IDs");
  assert(redactCleanRows[0].data.raw_data_capable === false, "verified clean records should be marked non-raw-capable");
  assert(
    redactCleanRows[0].data.content_release_level === "public_safe_redacted",
    "verified clean records should be marked public safe",
  );
  assert(redactCleanRows[0].data.part_count === 1, "redact should include derived part counts");
  assert(redactCleanRows[0].data.parts[0].char_count === Array.from(redactRawPrompt).length, "redact should derive char counts");
  assert(redactCleanRows[0].data.parts[0].word_count === redactRawPrompt.trim().split(/\s+/u).length, "redact should derive word counts");
  assert(redactCleanRows[0].data.parts[0].has_text === true, "redact should derive text presence");
  assert(!("text" in redactCleanRows[0].data.parts[0]), "redact must not keep raw text in derived parts");
  assert(
    Array.isArray(redactCleanRows[0].redactions) && redactCleanRows[0].redactions.length === 0,
    "redact should drop input redaction annotations instead of copying free strings",
  );

  const redactInit = runCli(["init", redactSourcePackageDir]);
  assert(redactInit.status === 0, "redact source package init should succeed");
  const redactSourceJsonl = `${redactSourceEvents.map((event) => JSON.stringify(event)).join("\n")}\n`;
  await writeFile(join(redactSourcePackageDir, "data", "jsonl", "events.jsonl"), redactSourceJsonl);

  await mkdir(redactNonEmptyOutputDir, { recursive: true });
  await writeFile(join(redactNonEmptyOutputDir, "occupied.txt"), "occupied\n");
  const redactNonEmptyOutput = runCli(["redact", redactSourcePackageDir, redactNonEmptyOutputDir]);
  assert(redactNonEmptyOutput.status === 1, "redact should refuse non-empty output directories");
  assert(
    redactNonEmptyOutput.stderr.includes("Refusing to redact into non-empty directory"),
    "redact should explain non-empty output refusals",
  );

  const redactOutput = runCli(["redact", redactSourcePackageDir, redactOutputDir]);
  assert(redactOutput.status === 3, "redact should use the distinct suppression exit code when records are suppressed");
  assert(redactOutput.stdout.includes("Records read: 10"), "redact should summarize source record count");
  assert(redactOutput.stdout.includes("Records projected: 2"), "redact should keep safe projected records");
  assert(redactOutput.stdout.includes("Records suppressed: 8"), "redact should summarize suppressions");
  assert(
    redactOutput.stdout.includes("Raw content handling: dropped by allowlist projection"),
    "redact should summarize allowlist dropping",
  );
  assertNoRawValues(redactOutput.stdout, redactRawValues, "redact command output must not echo raw values");
  assert(
    (await readFile(join(redactSourcePackageDir, "data", "jsonl", "events.jsonl"), "utf8")) === redactSourceJsonl,
    "redact must not mutate source package JSONL",
  );

  const redactOutputText = await readFile(join(redactOutputDir, "data", "jsonl", "events.jsonl"), "utf8");
  assertNoRawValues(redactOutputText, redactRawValues, "redacted JSONL must not include raw canary values");
  const redactedRecords = redactOutputText
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert(redactedRecords.length === 2, "redact should suppress unsafe envelope records and keep safe projections");
  assert(
    redactedRecords.every((record) => record.data.content_release_level === "public_safe_redacted"),
    "redact should mark only verified records public-safe",
  );
  assert(
    redactedRecords.every((record) => record.data.raw_data_capable === false),
    "redact should mark only verified records non-raw-capable",
  );
  assert(
    redactedRecords.every((record) => Array.isArray(record.redactions) && record.redactions.length === 0),
    "redact should drop all input redaction annotations from retained records",
  );
  assert(redactedRecords[0].conversation_id === redactedRecords[1].conversation_id, "same-run salt hashes should preserve within-dataset linkage");
  assert(redactedRecords[0].conversation_id !== "conv_allowlist_shared", "salted hashes must not expose raw conversation IDs");
  assert(redactedRecords[1].data.command_present === true, "redact should derive command presence without command strings");
  assert(redactedRecords[1].data.parts[0].tool_name === "shell", "redact should keep allowlisted tool names as derived part metadata");
  assert(redactedRecords.every((record) => /^sha256:[a-f0-9]{64}$/.test(record.consent.receipt_id)), "redact should hash every retained consent receipt ID");
  assert(!("trace" in redactedRecords[1]), "redact should drop trace infrastructure IDs");
  assert(!("extensions" in redactedRecords[1]), "redact should drop extensions");
  assert(
    redactedRecords.every((record) => !("harness_kind" in record.source) && !("harness_version" in record.source)),
    "redact should drop source harness kind and version fields",
  );
  assert(
    redactedRecords.every((record) => !("adapter_version" in record.source)),
    "redact should drop source adapter version fields",
  );
  assert(
    redactedRecords.every((record) => !("policy_version" in record.consent)),
    "redact should drop consent policy version fields",
  );
  assert(!("raw_source_hash" in redactedRecords[1].provenance), "redact should drop raw source hashes");
  assert(!("normalization_run_id" in redactedRecords[1].provenance), "redact should drop normalization run IDs");
  assert(!("kind" in redactedRecords[1].data), "redact data should contain derived facts only");

  const redactReportText = await readFile(join(redactOutputDir, "reports", "redaction-report.json"), "utf8");
  assertNoRawValues(redactReportText, redactRawValues, "redact report must not include raw values");
  const redactReport = JSON.parse(redactReportText);
  assert(redactReport.decision === "publishable", "redact report should describe the safe projected output as publishable");
  assert(redactReport.output_hash === sha256Hex(redactOutputText), "redact report output hash should match JSONL");
  assert(redactReport.summary.redacted_findings === 0, "allowlist redact should never claim masking redactions");
  assert(redactReport.summary.suppressed_records === 8, "redact report should count suppressed records");
  assert(redactReport.summary.review_required === true, "suppressed records should force review in redact reports");
  assert(redactReport.suppressions.length === 8, "redact report should itemize suppressed records");
  assert(
    redactReport.suppressions.every((suppression) => /^sha256:[a-f0-9]{64}$/.test(suppression.event_id)),
    "suppression entries should use hashed event IDs",
  );
  assert(
    redactReport.suppressions.some((suppression) => suppression.vector.includes("enum_invalid:source.adapter_name")),
    "redact should suppress unknown source adapter names",
  );
  assert(
    redactReport.suppressions.some((suppression) => suppression.vector.includes("enum_invalid:actor.role")),
    "redact should suppress unknown actor roles",
  );
  assert(
    redactReport.suppressions.some((suppression) => suppression.vector.includes("enum_invalid:consent.scope.1")),
    "redact should suppress unknown consent scopes",
  );
  assert(
    redactReport.suppressions.some((suppression) => suppression.vector.includes("enum_invalid:source.harness")),
    "redact should suppress unknown source harnesses",
  );
  assert(
    redactReport.suppressions.some((suppression) => suppression.vector.includes("number_invalid:sequence")),
    "redact should suppress records with out-of-bounds sequence values",
  );
  assert(
    redactReport.suppressions.some((suppression) => suppression.vector.includes("timestamp_invalid:event_time")),
    "redact should suppress Date.parse-truthy non-strict event_time strings",
  );

  const redactScan = runCli(["scan", redactOutputDir]);
  assert(redactScan.status === 0, "scan should pass redacted output");
  assertNoRawValues(redactScan.stdout, redactRawValues, "scan of redacted output must not echo raw values");

  const redactPreview = runCli(["preview", redactOutputDir]);
  assert(redactPreview.status === 0, "preview should accept redacted output");
  assertNoRawValues(redactPreview.stdout, redactRawValues, "preview of redacted output must not echo raw values");

  const redactManifest = runCli(["manifest", redactOutputDir]);
  assert(redactManifest.status === 0, "manifest should accept redacted output");
  const redactManifestText = await readFile(join(redactOutputDir, "metadata", "manifest.json"), "utf8");
  assertNoRawValues(redactManifestText, redactRawValues, "redacted manifest must not include raw values");
  const parsedRedactManifest = JSON.parse(redactManifestText);
  const redactedManifestFile = parsedRedactManifest.files.find((file) => file.path === "data/jsonl/events.jsonl");
  assert(redactedManifestFile.contains_raw_data === false, "manifest should mark verified redacted JSONL as non-raw");

  await assertRedactProjectsPackage({
    name: "minimal example package",
    packageDir: join(root, "examples", "minimal-package"),
    outputDir: redactMinimalExampleOutputDir,
  });
  await assertRedactProjectsPackage({
    name: "public-safe conversation example package",
    packageDir: join(root, "examples", "public-safe-conversation-package"),
    outputDir: redactPublicSafeExampleOutputDir,
  });

  const redactedEventValidation = runCli(["validate-events", redactMinimalExampleOutputDir]);
  assert(redactedEventValidation.status === 0, "redacted projections should pass envelope validation");

  for (const canary of highRiskRedactionCanaries) {
    await assertHighRiskRedactionCanary({
      canary,
      packageDir: join(workDir, `canary-${canary.name}-package`),
      reportPath: join(workDir, `${canary.name}-redaction-report.json`),
    });
  }

  const piiCanaryRecords = await readJsonlFixture(mediumRiskPersonalCanaryPath);
  const piiCanary = piiCanaryRecords[1];
  assert(piiCanary, "medium-risk personal canary fixture must include a second JSONL record");
  const fakeEmail = piiCanary.email;
  const fakeUrl = piiCanary.url;
  const fakePath = piiCanary.path;
  const fakeIp = piiCanary.ip;
  const piiImport = runCli(["import", mediumRiskPersonalCanaryPath, piiPackageDir]);
  assert(piiImport.status === 0, "import should accept valid JSONL with personal data");

  const piiScan = runCli(["scan", piiPackageDir]);
  assert(piiScan.status === 0, "medium-risk scan findings should not fail closed");
  for (const label of [
    "personal.email",
    "personal.ip_address",
    "private.full_url",
    "private.local_file_path",
  ]) {
    assert(piiScan.stdout.includes(label), `scan should report ${label}`);
  }
  assert(piiScan.stdout.includes("line 3: personal.email"), "scan should report physical JSONL line numbers");
  for (const rawValue of [fakeEmail, fakeUrl, fakePath, fakeIp]) {
    assert(!piiScan.stdout.includes(rawValue), "scan output must not echo personal or private values");
  }

  const piiPreview = runCli(["preview"], { cwd: piiPackageDir });
  assert(piiPreview.status === 0, "preview should summarize medium-risk packages");
  assert(piiPreview.stdout.includes("Decision: review_required"), "preview should include review decisions");
  for (const label of [
    "personal.email",
    "personal.ip_address",
    "private.full_url",
    "private.local_file_path",
  ]) {
    assert(piiPreview.stdout.includes(label), `preview should include ${label}`);
  }
  for (const rawValue of [fakeEmail, fakeUrl, fakePath, fakeIp]) {
    assert(!piiPreview.stdout.includes(rawValue), "preview must not echo personal or private values");
  }

  const piiPackageValidation = runCli(["validate-package"], { cwd: piiPackageDir });
  assert(piiPackageValidation.status === 0, "validate-package should not fail closed on medium-risk findings");
  assert(piiPackageValidation.stdout.includes("Package validation: passed"), "medium-risk package should pass gate");
  assert(piiPackageValidation.stdout.includes("Decision: review_required"), "medium-risk package should require review");
  for (const rawValue of [fakeEmail, fakeUrl, fakePath, fakeIp]) {
    assert(!piiPackageValidation.stdout.includes(rawValue), "package validation must not echo personal values");
  }

  const piiManifest = runCli(["manifest", piiPackageDir]);
  assert(piiManifest.status === 0, "manifest should write local review manifests for medium-risk packages");
  assert(piiManifest.stdout.includes("Validation: passed"), "manifest should pass medium-risk packages");
  for (const rawValue of [fakeEmail, fakeUrl, fakePath, fakeIp]) {
    assert(!piiManifest.stdout.includes(rawValue), "manifest output must not echo personal values");
  }
  const parsedPiiManifest = JSON.parse(await readFile(join(piiPackageDir, "metadata", "manifest.json"), "utf8"));
  assert(parsedPiiManifest.validation.status === "passed", "medium-risk generated manifests should pass validation");
  for (const rawValue of [fakeEmail, fakeUrl, fakePath, fakeIp]) {
    assert(!JSON.stringify(parsedPiiManifest).includes(rawValue), "generated manifests must not include personal values");
  }

  const piiReport = runCli(["report", piiPackageDir]);
  assert(piiReport.status === 0, "report should write medium-risk redaction reports");
  assert(piiReport.stdout.includes("Decision: review_required"), "report should summarize review decisions");
  const parsedPiiReport = JSON.parse(await readFile(join(piiPackageDir, "reports", "redaction-report.json"), "utf8"));
  assert(parsedPiiReport.schema_version === "0.1.0", "report should declare schema version");
  assert(/^sha256:[a-f0-9]{64}$/.test(parsedPiiReport.input_hash), "report should include input hash");
  assert(/^sha256:[a-f0-9]{64}$/.test(parsedPiiReport.output_hash), "report should include output hash");
  assert(parsedPiiReport.decision === "review_required", "medium-risk report should require review");
  assert(parsedPiiReport.summary.blocked_findings === 0, "medium-risk report should not count blocked findings");
  assert(parsedPiiReport.summary.redacted_findings === 0, "scan report should not claim redaction");
  for (const label of [
    "personal.email",
    "personal.ip_address",
    "private.full_url",
    "private.local_file_path",
  ]) {
    assert(JSON.stringify(parsedPiiReport).includes(label), `report should include ${label}`);
  }
  for (const rawValue of [fakeEmail, fakeUrl, fakePath, fakeIp]) {
    assert(!JSON.stringify(parsedPiiReport).includes(rawValue), "report must not include raw personal values");
  }

  const phoneCanaryRecords = await readJsonlFixture(mediumRiskPhoneNumberCanaryPath);
  const phoneRawValues = phoneCanaryRecords.flatMap((record) => stringValues(record));
  const phoneImport = runCli(["import", mediumRiskPhoneNumberCanaryPath, phonePackageDir]);
  assert(phoneImport.status === 0, "import should accept valid JSONL with phone-number canary text");

  const phoneScan = runCli(["scan", phonePackageDir]);
  assert(phoneScan.status === 0, "phone-number scan findings should not fail closed");
  assert(phoneScan.stdout.includes("personal.phone_number"), "scan should report personal.phone_number");
  assertNoRawValues(phoneScan.stdout, phoneRawValues, "scan output must not echo phone-number values");

  await writeFile(
    phoneNegativeFixturePath,
    [
      { text: "sha256:abc0000000000000000000000000000000000000000000000000000000000000" },
      { text: "2026-06-30T09:00:00.000Z" },
      { text: "1.2.3" },
      { text: "1234567890" },
    ]
      .map((record) => JSON.stringify(record))
      .join("\n") + "\n",
  );
  const phoneNegativeImport = runCli(["import", phoneNegativeFixturePath, phoneNegativePackageDir]);
  assert(phoneNegativeImport.status === 0, "import should accept phone-number negative coverage JSONL");

  const phoneNegativeScan = runCli(["scan", phoneNegativePackageDir]);
  assert(phoneNegativeScan.status === 0, "phone-number negative coverage should scan cleanly");
  assert(
    !phoneNegativeScan.stdout.includes("personal.phone_number"),
    "scan should not report personal.phone_number for hashes, timestamps, versions, or plain IDs",
  );

  const envCanaryRecords = await readJsonlFixture(mediumRiskEnvAssignmentCanaryPath);
  const envRawValues = envCanaryRecords.flatMap((record) => stringValues(record));
  const envImport = runCli(["import", mediumRiskEnvAssignmentCanaryPath, envPackageDir]);
  assert(envImport.status === 0, "import should accept valid JSONL with env-assignment canary text");

  const envScan = runCli(["scan", envPackageDir]);
  assert(envScan.status === 0, "env-assignment scan findings should not fail closed");
  assert(envScan.stdout.includes("secret.env_assignment"), "scan should report secret.env_assignment");
  assertNoRawValues(envScan.stdout, envRawValues, "scan output must not echo env-assignment values");

  const envPreview = runCli(["preview"], { cwd: envPackageDir });
  assert(envPreview.status === 0, "preview should summarize env-assignment packages");
  assert(envPreview.stdout.includes("Decision: review_required"), "preview should include review decisions");
  assert(envPreview.stdout.includes("secret.env_assignment"), "preview should include secret.env_assignment");
  assertNoRawValues(envPreview.stdout, envRawValues, "preview must not echo env-assignment values");

  const envPackageValidation = runCli(["validate-package"], { cwd: envPackageDir });
  assert(envPackageValidation.status === 0, "validate-package should not fail closed on env-assignment findings");
  assert(envPackageValidation.stdout.includes("Package validation: passed"), "env-assignment package should pass gate");
  assert(
    envPackageValidation.stdout.includes("Decision: review_required"),
    "env-assignment package should require review",
  );
  assertNoRawValues(
    envPackageValidation.stdout,
    envRawValues,
    "package validation must not echo env-assignment values",
  );

  const envManifest = runCli(["manifest", envPackageDir]);
  assert(envManifest.status === 0, "manifest should write local review manifests for env-assignment packages");
  assert(envManifest.stdout.includes("Validation: passed"), "manifest should pass env-assignment packages");
  assertNoRawValues(envManifest.stdout, envRawValues, "manifest output must not echo env-assignment values");
  const parsedEnvManifest = JSON.parse(await readFile(join(envPackageDir, "metadata", "manifest.json"), "utf8"));
  assert(parsedEnvManifest.validation.status === "passed", "env-assignment generated manifests should pass validation");
  assertNoRawValues(
    JSON.stringify(parsedEnvManifest),
    envRawValues,
    "generated manifests must not include env-assignment values",
  );

  const envReport = runCli(["report", envPackageDir]);
  assert(envReport.status === 0, "report should write env-assignment redaction reports");
  assert(envReport.stdout.includes("Decision: review_required"), "env-assignment report should summarize decisions");
  assertNoRawValues(envReport.stdout, envRawValues, "report output must not echo env-assignment values");
  const parsedEnvReport = JSON.parse(await readFile(join(envPackageDir, "reports", "redaction-report.json"), "utf8"));
  assert(parsedEnvReport.decision === "review_required", "env-assignment report should require review");
  assert(parsedEnvReport.summary.blocked_findings === 0, "env-assignment report should not count blocked findings");
  assert(parsedEnvReport.summary.redacted_findings === 0, "env-assignment report should not claim redaction");
  assert(JSON.stringify(parsedEnvReport).includes("secret.env_assignment"), "report should include secret.env_assignment");
  assertNoRawValues(
    JSON.stringify(parsedEnvReport),
    envRawValues,
    "report must not include raw env-assignment values",
  );

  await mkdir(join(packageDir, "metadata"), { recursive: true });
  const manifestJson = `${JSON.stringify({
    package_id: "od4a-cli-check",
    version: "0.1.0",
    release_tier: "local_review",
    schema_version: "0.1.0",
    publisher: {
      name: "OD4A CLI test steward",
      contact: "privacy@example.invalid",
    },
    source_adapters: [
      {
        name: "od4a-cli-check",
        version: "0.1.0",
        capture_method: "manual_import",
      },
    ],
    files: [{ path: "data/jsonl/events.jsonl" }],
    consent_receipts: [],
    redaction_reports: [],
    validation: { status: "draft" },
  })}\n`;
  await writeFile(join(packageDir, "metadata", "manifest.json"), manifestJson);

  const inspected = runCli(["inspect"], { cwd: packageDir });
  assert(inspected.status === 0, "inspect should succeed from a package directory");
  assert(inspected.stdout.includes("Package: od4a-cli-check"), "inspect should summarize package id");

  const consentDraft = runCli(["consent-draft"], { cwd: packageDir });
  assert(consentDraft.status === 0, "consent-draft should write draft receipts");
  assert(consentDraft.stdout.includes("Status: draft"), "consent-draft should not activate consent");
  const parsedConsentDraft = JSON.parse(await readFile(join(packageDir, "receipts", "consent-draft.json"), "utf8"));
  assert(parsedConsentDraft.status === "draft", "generated consent receipt must remain draft");
  assert(
    parsedConsentDraft.package_manifest_hash === sha256Hex(manifestJson),
    "generated consent receipt should bind the exact manifest hash",
  );
  assert(
    parsedConsentDraft.source_scope.time_scope.mode === "one_time",
    "generated consent receipt should scope draft consent to one package",
  );
  assert(
    parsedConsentDraft.source_scope.adapters[0].name === "od4a-cli-check",
    "generated consent receipt should carry manifest adapter metadata",
  );
  assert(
    !("url" in parsedConsentDraft.withdrawal) && !("email" in parsedConsentDraft.withdrawal),
    "draft consent receipt should not invent an actionable withdrawal path",
  );

  const consentValidation = runCli(["validate-consent", "receipts/consent-draft.json", "."], { cwd: packageDir });
  assert(consentValidation.status === 0, "validate-consent should pass generated draft receipts");
  assert(consentValidation.stdout.includes("Consent validation: passed"), "valid consent draft should pass");

  const malformedScopeConsent = {
    ...parsedConsentDraft,
    source_scope: {
      ...parsedConsentDraft.source_scope,
      sources: [parsedConsentDraft.source_scope.sources[0], ""],
    },
    data_classes: [parsedConsentDraft.data_classes[0], 42],
    purposes: [parsedConsentDraft.purposes[0], " "],
    recipient_classes: [parsedConsentDraft.recipient_classes[0], "unsupported_recipient_class"],
  };
  await writeFile(
    join(packageDir, "receipts", "malformed-scope-consent.json"),
    `${JSON.stringify(malformedScopeConsent)}\n`,
  );
  const malformedScopeValidation = runCli(["validate-consent", "receipts/malformed-scope-consent.json", "."], {
    cwd: packageDir,
  });
  assert(malformedScopeValidation.status === 1, "validate-consent should reject malformed scope arrays");
  for (const issue of [
    "source_scope.sources_values_required",
    "data_classes_values_required",
    "purposes_values_required",
    "recipient_classes_invalid",
  ]) {
    assert(malformedScopeValidation.stdout.includes(issue), `validate-consent should report ${issue}`);
  }

  const wrongHashConsent = {
    ...parsedConsentDraft,
    package_manifest_hash: `sha256:${"0".repeat(64)}`,
  };
  await writeFile(join(packageDir, "receipts", "wrong-hash-consent.json"), `${JSON.stringify(wrongHashConsent)}\n`);
  const wrongHashValidation = runCli(["validate-consent", "receipts/wrong-hash-consent.json", "."], {
    cwd: packageDir,
  });
  assert(wrongHashValidation.status === 1, "validate-consent should reject manifest hash mismatches");
  assert(
    wrongHashValidation.stdout.includes("package_manifest_hash_mismatch"),
    "validate-consent should report manifest hash mismatch",
  );

  const activeWithoutWithdrawalPath = {
    ...parsedConsentDraft,
    status: "active",
  };
  await writeFile(
    join(packageDir, "receipts", "active-missing-withdrawal.json"),
    `${JSON.stringify(activeWithoutWithdrawalPath)}\n`,
  );
  const activeWithdrawalValidation = runCli(
    ["validate-consent", "receipts/active-missing-withdrawal.json", "."],
    {
      cwd: packageDir,
    },
  );
  assert(activeWithdrawalValidation.status === 1, "validate-consent should reject active consent without a path");
  assert(
    activeWithdrawalValidation.stdout.includes("withdrawal_path_required_for_active_consent"),
    "validate-consent should report missing active withdrawal path",
  );

  const draftWithdrawal = runCli(["withdraw-consent", "receipts/consent-draft.json"], { cwd: packageDir });
  assert(draftWithdrawal.status === 1, "withdraw-consent should reject non-active receipts");
  assert(
    draftWithdrawal.stdout.includes("active_status_required_for_withdrawal"),
    "withdraw-consent should require active receipts",
  );

  const activeConsent = {
    ...parsedConsentDraft,
    status: "active",
    withdrawal: {
      method: "email",
      email: "privacy@example.invalid",
    },
  };
  await writeFile(join(packageDir, "receipts", "active-consent.json"), `${JSON.stringify(activeConsent)}\n`);
  const activeConsentValidation = runCli(["validate-consent", "receipts/active-consent.json", "."], {
    cwd: packageDir,
  });
  assert(activeConsentValidation.status === 0, "validate-consent should pass active consent with a withdrawal path");

  const withdrawnPath = join(packageDir, "receipts", "withdrawn-consent.json");
  const withdrawnConsent = runCli(["withdraw-consent", "receipts/active-consent.json", withdrawnPath], {
    cwd: packageDir,
  });
  assert(withdrawnConsent.status === 0, "withdraw-consent should write withdrawn receipts");
  assert(withdrawnConsent.stdout.includes("Status: withdrawn"), "withdraw-consent should summarize withdrawn status");

  const parsedWithdrawnConsent = JSON.parse(await readFile(withdrawnPath, "utf8"));
  assert(parsedWithdrawnConsent.status === "withdrawn", "withdrawn receipt should have withdrawn status");
  assert(parsedWithdrawnConsent.tombstone.previous_status === "active", "withdrawn receipt should record previous status");
  assert(parsedWithdrawnConsent.tombstone.reason_class === "user_withdrawal", "withdrawn receipt should record reason class");
  assert(
    !("note" in parsedWithdrawnConsent.tombstone),
    "withdrawn tombstone should not carry free-form withdrawal reasons",
  );

  const withdrawnValidation = runCli(["validate-consent", "receipts/withdrawn-consent.json", "."], {
    cwd: packageDir,
  });
  assert(withdrawnValidation.status === 0, "validate-consent should pass withdrawn receipts with tombstones");

  await writeFile(sourcePath, '{"id":1}\nnot json\n');
  const invalidImport = runCli(["import", sourcePath, invalidImportPackageDir]);
  assert(invalidImport.status !== 0, "import should reject invalid JSONL");
  assert(invalidImport.stderr.includes("Invalid JSON on line 2"), "import should identify the invalid JSONL line");

  await rm(workDir, { recursive: true, force: true });

  console.log("Validated od4a CLI commands.");
}

await main();
