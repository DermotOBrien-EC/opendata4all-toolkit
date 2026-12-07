import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";

import { CliExit, isNonEmptyString, jsonlLines, markdownCell, markdownList, sha256Hex } from "./util.mjs";
import { analyzePackage } from "./scan.mjs";

export async function initPackage(packageDir) {
  const target = resolve(process.cwd(), packageDir);

  let entries = [];
  try {
    entries = await readdir(target);
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }
  if (entries.length > 0) {
    throw new CliExit(1, [`Refusing to initialize non-empty directory: ${target}`]);
  }

  await mkdir(resolve(target, "data", "jsonl"), { recursive: true });
  await mkdir(resolve(target, "metadata"), { recursive: true });
  await mkdir(resolve(target, "receipts"), { recursive: true });
  await mkdir(resolve(target, "reports"), { recursive: true });
  await mkdir(resolve(target, "signatures"), { recursive: true });

  await writeFile(
    resolve(target, "README.md"),
    [
      "# OD4A Package",
      "",
      "This directory was initialized by od4a init.",
      "It is a local scaffold and does not yet contain a release manifest.",
      "",
    ].join("\n"),
  );

  for (const relativePath of [
    ["data", "jsonl", ".gitkeep"],
    ["metadata", ".gitkeep"],
    ["receipts", ".gitkeep"],
    ["reports", ".gitkeep"],
    ["signatures", ".gitkeep"],
  ]) {
    await writeFile(resolve(target, ...relativePath), "");
  }
}

export async function exportJsonl(packageDir, outputPath) {
  const sourcePath = resolve(process.cwd(), packageDir, "data", "jsonl", "events.jsonl");

  let contents;
  try {
    contents = await readFile(sourcePath, "utf8");
  } catch (error) {
    throw new CliExit(1, [`Unable to read exported JSONL at ${sourcePath}`, error.message]);
  }

  if (outputPath) {
    const destinationPath = resolve(process.cwd(), outputPath);
    await writeFile(destinationPath, contents);
    console.log(`Exported JSONL to ${destinationPath}`);
    return;
  }

  process.stdout.write(contents);
}

function safePackageId(packageRoot) {
  const stem = basename(packageRoot).toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  return stem.length > 0 ? `od4a-${stem}` : "od4a-package";
}

function adapterFromEvent(event) {
  if (!event?.source || typeof event.source !== "object") {
    return null;
  }

  if (!isNonEmptyString(event.source.adapter_name) || !isNonEmptyString(event.source.adapter_version)) {
    return null;
  }

  return {
    name: event.source.adapter_name,
    version: event.source.adapter_version,
    ...(isNonEmptyString(event.source.capture_method) ? { capture_method: event.source.capture_method } : {}),
  };
}

function inferSourceAdapters(events) {
  const adapters = new Map();

  for (const event of events) {
    const adapter = adapterFromEvent(event);
    if (!adapter) {
      continue;
    }

    const key = `${adapter.name}:${adapter.version}:${adapter.capture_method ?? ""}`;
    adapters.set(key, adapter);
  }

  if (adapters.size > 0) {
    return [...adapters.values()].sort((left, right) => left.name.localeCompare(right.name));
  }

  return [
    {
      name: "od4a-manual-jsonl",
      version: "0.1.0",
      capture_method: "manual_import",
    },
  ];
}

export async function listPackageJsonFiles(packageRoot, directoryName) {
  const directoryPath = resolve(packageRoot, directoryName);

  let entries;
  try {
    entries = await readdir(directoryPath, { withFileTypes: true });
  } catch (error) {
    if (error.code === "ENOENT") {
      return [];
    }
    throw error;
  }

  return entries
    .filter((entry) => entry.isFile() && entry.name.endsWith(".json"))
    .map((entry) => `${directoryName}/${entry.name}`)
    .sort();
}

function declaresRawDataExcluded(event) {
  return (
    (event?.data?.raw_data_capable === false && event?.data?.content_release_level === "public_safe_redacted") ||
    (event?.raw_data_capable === false && event?.content_release_level === "public_safe_redacted")
  );
}

export async function buildPackageManifest(packageDir) {
  const packageRoot = resolve(process.cwd(), packageDir);
  const eventsPath = resolve(packageRoot, "data", "jsonl", "events.jsonl");

  let contents;
  try {
    contents = await readFile(eventsPath);
  } catch (error) {
    throw new CliExit(1, [`Unable to read canonical JSONL at ${eventsPath}`, error.message]);
  }

  const lines = jsonlLines(contents);
  if (lines.length === 0) {
    throw new CliExit(1, [`Canonical JSONL is empty at ${eventsPath}`]);
  }

  const events = [];
  for (const [index, line] of lines.entries()) {
    try {
      events.push(JSON.parse(line));
    } catch (error) {
      throw new CliExit(1, [`Invalid JSON on record ${index + 1} of ${eventsPath}`, error.message]);
    }
  }

  const analysis = await analyzePackage(packageDir);
  const blockedFindings = analysis.findings.filter((finding) => finding.severity === "high").length;
  const mediumFindings = analysis.findings.filter((finding) => finding.severity === "medium").length;
  const checkedAt = new Date().toISOString();
  const containsRawData = events.some((event) => !declaresRawDataExcluded(event));

  return {
    schema_version: "0.1.0",
    package_id: safePackageId(packageRoot),
    version: "0.1.0",
    release_tier: "local_review",
    created_at: checkedAt,
    publisher: {
      name: "TODO: publisher or steward name",
      contact: "TODO: publisher or steward contact",
    },
    license: {
      id: "NOASSERTION",
      access_terms: "Local review manifest only. Do not publish without consent, redaction, and release review.",
    },
    source_adapters: inferSourceAdapters(events),
    files: [
      {
        path: "data/jsonl/events.jsonl",
        media_type: "application/jsonl",
        sha256: sha256Hex(contents),
        bytes: contents.byteLength,
        row_count: lines.length,
        schema_id: events.every((event) => event.schema_version === "0.1.0")
          ? "https://opendata4all.org/schemas/interaction-event.schema.json"
          : undefined,
        contains_raw_data: containsRawData,
      },
    ].map((file) => Object.fromEntries(Object.entries(file).filter(([, value]) => value !== undefined))),
    consent_receipts: await listPackageJsonFiles(packageRoot, "receipts"),
    redaction_reports: await listPackageJsonFiles(packageRoot, "reports"),
    validation: {
      status: blockedFindings > 0 ? "failed" : "passed",
      checked_at: checkedAt,
      notes:
        blockedFindings > 0
          ? `Local manifest generation found ${blockedFindings} blocked finding(s).`
          : mediumFindings > 0
            ? `Local manifest generation found ${mediumFindings} review-required finding(s).`
            : "Local manifest generation found no deterministic risk findings.",
    },
  };
}

export async function writePackageManifest(packageDir) {
  const packageRoot = resolve(process.cwd(), packageDir);
  const targetPath = resolve(packageRoot, "metadata", "manifest.json");
  const manifest = await buildPackageManifest(packageDir);

  await mkdir(dirname(targetPath), { recursive: true });
  await writeFile(targetPath, `${JSON.stringify(manifest, null, 2)}\n`);

  console.log(`Wrote package manifest to ${targetPath}`);
  console.log(`Release tier: ${manifest.release_tier}`);
  console.log(`Files: ${manifest.files.length}`);
  console.log(`Validation: ${manifest.validation.status}`);
}

function releaseStatusForCard(manifest) {
  const rawFileCount = Array.isArray(manifest.files)
    ? manifest.files.filter((file) => file.contains_raw_data === true).length
    : 0;

  if (manifest.validation?.status === "failed") {
    return "Blocked for release until failed validation findings are resolved.";
  }

  if (rawFileCount > 0 || ["local_review", "raw_vault"].includes(manifest.release_tier)) {
    return "Local review only. This card is not publication approval.";
  }

  return "Release review required before upload or publication.";
}

function datasetCardFrontMatter(manifest) {
  const licenseId = markdownCell(manifest.license?.id ?? "NOASSERTION") || "NOASSERTION";
  const releaseTier = markdownCell(manifest.release_tier ?? "unknown");

  return [
    "---",
    `license: ${licenseId}`,
    "tags:",
    "- opendata4all",
    "- ai-interactions",
    `- ${releaseTier}`,
    "---",
    "",
  ].join("\n");
}

function buildDatasetCard(manifest) {
  const files = Array.isArray(manifest.files) ? manifest.files : [];
  const rawFileCount = files.filter((file) => file.contains_raw_data === true).length;
  const totalRows = files.reduce((sum, file) => sum + (Number.isInteger(file.row_count) ? file.row_count : 0), 0);
  const totalBytes = files.reduce((sum, file) => sum + (Number.isInteger(file.bytes) ? file.bytes : 0), 0);
  const adapters = Array.isArray(manifest.source_adapters) ? manifest.source_adapters : [];
  const fileRows = files.map(
    (file) =>
      `| ${markdownCell(file.path)} | ${markdownCell(file.media_type)} | ${markdownCell(file.row_count ?? "")} | ${markdownCell(
        file.bytes ?? "",
      )} | ${markdownCell(file.sha256)} | ${file.contains_raw_data === true ? "yes" : "no"} |`,
  );
  const adapterRows = adapters.map(
    (adapter) =>
      `| ${markdownCell(adapter.name)} | ${markdownCell(adapter.version)} | ${markdownCell(adapter.capture_method ?? "")} |`,
  );

  return `${datasetCardFrontMatter(manifest)}# ${markdownCell(manifest.package_id ?? "OD4A Package")}

Generated by \`od4a dataset-card\` from \`metadata/manifest.json\`. This card is
metadata only and does not include raw interaction content.

## Status

- Package ID: ${markdownCell(manifest.package_id ?? "unknown")}
- Version: ${markdownCell(manifest.version ?? "unknown")}
- Release tier: ${markdownCell(manifest.release_tier ?? "unknown")}
- Validation: ${markdownCell(manifest.validation?.status ?? "unknown")}
- Publication status: ${releaseStatusForCard(manifest)}

## Contents

- Files: ${files.length}
- JSONL rows: ${totalRows}
- Bytes: ${totalBytes}
- Files marked as raw data: ${rawFileCount}

| Path | Media type | Rows | Bytes | SHA-256 | Raw data |
| --- | --- | ---: | ---: | --- | --- |
${fileRows.length > 0 ? fileRows.join("\n") : "| None recorded. |  |  |  |  |  |"}

## Source Adapters

| Name | Version | Capture method |
| --- | --- | --- |
${adapterRows.length > 0 ? adapterRows.join("\n") : "| None recorded. |  |  |"}

## Consent And Redaction

Consent receipts:

${markdownList(manifest.consent_receipts)}

Redaction reports:

${markdownList(manifest.redaction_reports)}

## License And Access

- License: ${markdownCell(manifest.license?.id ?? "NOASSERTION")}
- Access terms: ${markdownCell(manifest.license?.access_terms ?? "Not specified.")}
- Publisher/steward: ${markdownCell(manifest.publisher?.name ?? "Not specified.")}
- Contact: ${markdownCell(manifest.publisher?.contact ?? "Not specified.")}

## Safety Notes

- Generated cards are local metadata artifacts and do not upload or publish data.
- Raw or local-review packages require additional consent, redaction, and release
  review before sharing.
- Do not treat redacted records as anonymous without a separate anonymization
  assessment.
`;
}

export async function writeDatasetCard(packageDir, outputPath) {
  const packageRoot = resolve(process.cwd(), packageDir);
  const { manifest } = await readPackageManifest(packageDir);
  const targetPath = outputPath ? resolve(process.cwd(), outputPath) : resolve(packageRoot, "metadata", "dataset-card.md");
  const card = buildDatasetCard(manifest);

  await mkdir(dirname(targetPath), { recursive: true });
  await writeFile(targetPath, card);

  console.log(`Wrote dataset card to ${targetPath}`);
  console.log(`Release tier: ${manifest.release_tier ?? "(unknown)"}`);
  console.log(`Validation: ${manifest.validation?.status ?? "(unknown)"}`);
}

export async function readCanonicalEvents(packageDir) {
  const eventsPath = resolve(process.cwd(), packageDir, "data", "jsonl", "events.jsonl");

  let contents;
  try {
    contents = await readFile(eventsPath);
  } catch (error) {
    throw new CliExit(1, [`Unable to read canonical JSONL at ${eventsPath}`, error.message]);
  }

  const lines = jsonlLines(contents);
  if (lines.length === 0) {
    throw new CliExit(1, [`Canonical JSONL is empty at ${eventsPath}`]);
  }

  const events = [];
  for (const [index, line] of lines.entries()) {
    try {
      events.push(JSON.parse(line));
    } catch (error) {
      throw new CliExit(1, [`Invalid JSON on record ${index + 1} of ${eventsPath}`, error.message]);
    }
  }

  return { events, eventsPath };
}

function textPartStats(data) {
  let count = 0;
  let charCount = 0;

  if (!Array.isArray(data?.parts)) {
    return { count, charCount };
  }

  for (const part of data.parts) {
    if (part?.type === "text" && typeof part.text === "string") {
      count += 1;
      charCount += part.text.length;
    }
  }

  return { count, charCount };
}

function joinedList(value) {
  return Array.isArray(value) ? value.map((item) => String(item)).sort().join("|") : "";
}

const derivedEventTableColumns = [
  { name: "schema_version", type: "string", nullable: false },
  { name: "table", type: "string", nullable: false },
  { name: "event_id", type: "string", nullable: false },
  { name: "event_type", type: "string", nullable: false },
  { name: "event_time", type: "string", nullable: false },
  { name: "conversation_id", type: "string", nullable: false },
  { name: "turn_id", type: "string", nullable: false },
  { name: "sequence", type: "integer", nullable: true },
  { name: "source_adapter", type: "string", nullable: false },
  { name: "source_capture_method", type: "string", nullable: false },
  { name: "actor_type", type: "string", nullable: false },
  { name: "actor_role", type: "string", nullable: false },
  { name: "consent_status", type: "string", nullable: false },
  { name: "consent_scope", type: "string", nullable: false },
  { name: "risk_severity", type: "string", nullable: false },
  { name: "risk_score", type: "number", nullable: true },
  { name: "risk_labels", type: "string", nullable: false },
  { name: "data_kind", type: "string", nullable: false },
  { name: "content_release_level", type: "string", nullable: false },
  { name: "text_part_count", type: "integer", nullable: false },
  { name: "text_char_count", type: "integer", nullable: false },
  { name: "has_tool_command", type: "boolean", nullable: false },
];

function derivedEventTableSchema(rowCount) {
  return {
    schema_version: "0.1.0",
    table: "events",
    format: "jsonl",
    source_path: "data/jsonl/events.jsonl",
    row_count: rowCount,
    raw_data_included: false,
    columns: derivedEventTableColumns,
  };
}

function derivedEventRow(event) {
  const stats = textPartStats(event.data);

  return {
    schema_version: "0.1.0",
    table: "events",
    event_id: event.event_id ?? "",
    event_type: event.event_type ?? "",
    event_time: event.event_time ?? "",
    conversation_id: event.conversation_id ?? "",
    turn_id: event.turn_id ?? "",
    sequence: Number.isInteger(event.sequence) ? event.sequence : null,
    source_adapter: event.source?.adapter_name ?? "",
    source_capture_method: event.source?.capture_method ?? "",
    actor_type: event.actor?.type ?? "",
    actor_role: event.actor?.role ?? "",
    consent_status: event.consent?.status ?? "",
    consent_scope: joinedList(event.consent?.scope),
    risk_severity: event.risk?.severity ?? "",
    risk_score: typeof event.risk?.score === "number" ? event.risk.score : null,
    risk_labels: joinedList(event.risk?.labels),
    data_kind: event.data?.kind ?? "",
    content_release_level: event.data?.content_release_level ?? "",
    text_part_count: stats.count,
    text_char_count: stats.charCount,
    has_tool_command: typeof event.data?.command === "string",
  };
}

export async function writeDerivedTables(packageDir, outputDir) {
  const packageRoot = resolve(process.cwd(), packageDir);
  const targetRoot = outputDir ? resolve(process.cwd(), outputDir) : resolve(packageRoot, "data", "tables");
  const targetPath = resolve(targetRoot, "events.jsonl");
  const schemaPath = resolve(targetRoot, "events.schema.json");
  const { events, eventsPath } = await readCanonicalEvents(packageDir);
  if (targetPath === eventsPath) {
    throw new CliExit(1, [`Refusing to overwrite canonical JSONL at ${eventsPath}`]);
  }

  const rows = events.map(derivedEventRow);
  const tableSchema = derivedEventTableSchema(rows.length);

  await mkdir(targetRoot, { recursive: true });
  await writeFile(targetPath, `${rows.map((row) => JSON.stringify(row)).join("\n")}\n`);
  await writeFile(schemaPath, `${JSON.stringify(tableSchema, null, 2)}\n`);

  console.log(`Wrote derived event table to ${targetPath}`);
  console.log(`Schema: ${schemaPath}`);
  console.log(`Rows: ${rows.length}`);
  console.log("Raw text included: no");
}

export async function readPackageManifest(packageDir) {
  const manifestPath = resolve(process.cwd(), packageDir, "metadata", "manifest.json");

  let contents;
  try {
    contents = await readFile(manifestPath);
  } catch (error) {
    throw new CliExit(1, [`Unable to read manifest at ${manifestPath}`, error.message]);
  }

  let manifest;
  try {
    manifest = JSON.parse(contents.toString("utf8"));
  } catch (error) {
    throw new CliExit(1, [`Invalid JSON in manifest at ${manifestPath}`, error.message]);
  }

  return {
    manifest,
    manifestHash: sha256Hex(contents),
    manifestPath,
  };
}

export async function inspectPackage(packageDir) {
  const { manifest } = await readPackageManifest(packageDir);

  const fileCount = Array.isArray(manifest.files) ? manifest.files.length : 0;
  const consentCount = Array.isArray(manifest.consent_receipts) ? manifest.consent_receipts.length : 0;
  const reportCount = Array.isArray(manifest.redaction_reports) ? manifest.redaction_reports.length : 0;

  console.log(`Package: ${manifest.package_id ?? "(unknown)"}`);
  console.log(`Version: ${manifest.version ?? "(unknown)"}`);
  console.log(`Release tier: ${manifest.release_tier ?? "(unknown)"}`);
  console.log(`Schema version: ${manifest.schema_version ?? "(unknown)"}`);
  console.log(`Files: ${fileCount}`);
  console.log(`Consent receipts: ${consentCount}`);
  console.log(`Redaction reports: ${reportCount}`);
  console.log(`Validation: ${manifest.validation?.status ?? "(unknown)"}`);
}
