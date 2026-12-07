import { chmod, copyFile, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

import {
  CliExit,
  hasNonEmptyArray,
  isNonEmptyString,
  jsonlLines,
  markdownCell,
  markdownList,
  readPackageJsonFile,
  resolvePackageFile,
  sha256Hex,
} from "./util.mjs";
import { readPackageManifest } from "./package.mjs";
import { consentReceiptDirectoryIssues } from "./consent.mjs";
import { listPackageSignatureFiles, packageSignatureIssues } from "./sign.mjs";

const PUBLISH_HF_USAGE =
  "Usage: od4a publish-hf [package-dir] --repo <namespace/dataset> [--branch <name>] [--dry-run] [--yes]";

function hfLicenseKey(manifest) {
  const id = markdownCell(manifest.license?.id ?? "");

  if (!id || id === "NOASSERTION") {
    return "other";
  }

  return id.toLowerCase();
}

function hfSizeCategory(rowCount) {
  if (rowCount < 1_000) {
    return "n<1K";
  }
  if (rowCount < 10_000) {
    return "1K<n<10K";
  }
  if (rowCount < 100_000) {
    return "10K<n<100K";
  }
  if (rowCount < 1_000_000) {
    return "100K<n<1M";
  }
  if (rowCount < 10_000_000) {
    return "1M<n<10M";
  }
  if (rowCount < 100_000_000) {
    return "10M<n<100M";
  }
  if (rowCount < 1_000_000_000) {
    return "100M<n<1B";
  }

  return "n>1B";
}

async function fileIntegrity(packageRoot, file) {
  const filePath = resolvePackageFile(packageRoot, file.path, "manifest_file");
  const issues = [];
  let contents;

  try {
    contents = await readFile(filePath);
  } catch {
    return [`manifest_file_read_failed:${file.path}`];
  }

  if (isNonEmptyString(file.sha256) && file.sha256 !== sha256Hex(contents)) {
    issues.push(`file_sha256_mismatch:${file.path}`);
  }

  if (Number.isInteger(file.bytes) && file.bytes !== contents.byteLength) {
    issues.push(`file_byte_count_mismatch:${file.path}`);
  }

  if (file.media_type === "application/jsonl" && Number.isInteger(file.row_count)) {
    const rowCount = jsonlLines(contents).length;
    if (file.row_count !== rowCount) {
      issues.push(`file_row_count_mismatch:${file.path}`);
    }
  }

  return issues;
}

async function validateHfSamplePackage(packageRoot, manifest, manifestHash) {
  const issues = [];
  const files = Array.isArray(manifest.files) ? manifest.files : [];
  const dataFiles = files.filter((file) => file.media_type === "application/jsonl");

  issues.push(...(await consentReceiptDirectoryIssues(packageRoot, manifest)));
  issues.push(...(await packageSignatureIssues(packageRoot, manifest, manifestHash)));

  if (manifest.release_tier !== "public_release") {
    issues.push("release_tier_must_be_public_release");
  }

  if (manifest.validation?.status !== "passed") {
    issues.push("manifest_validation_must_be_passed");
  }

  if (files.length === 0) {
    issues.push("manifest_files_required");
  }

  if (dataFiles.length === 0) {
    issues.push("hf_jsonl_data_file_required");
  }

  for (const file of files) {
    if (file.contains_raw_data !== false) {
      issues.push(`contains_raw_data_false_required:${file.path}`);
    }
  }

  if (!hasNonEmptyArray(manifest.consent_receipts)) {
    issues.push("consent_receipts_required");
  }

  if (!hasNonEmptyArray(manifest.redaction_reports)) {
    issues.push("redaction_reports_required");
  }

  for (const file of files) {
    try {
      issues.push(...(await fileIntegrity(packageRoot, file)));
    } catch (error) {
      issues.push(error.message);
    }
  }

  const fileHashes = new Set(files.map((file) => file.sha256).filter(isNonEmptyString));

  for (const receiptPath of manifest.consent_receipts ?? []) {
    try {
      const receipt = await readPackageJsonFile(packageRoot, receiptPath, "consent_receipt");
      if (receipt.status !== "active") {
        issues.push(`consent_receipt_not_active:${receiptPath}`);
      }
      if (receipt.release_tier !== "public_release") {
        issues.push(`consent_receipt_release_tier_mismatch:${receiptPath}`);
      }
      if (receipt.package_manifest_hash !== manifestHash) {
        issues.push(`consent_receipt_manifest_hash_mismatch:${receiptPath}`);
      }
    } catch (error) {
      issues.push(error.message);
    }
  }

  for (const reportPath of manifest.redaction_reports ?? []) {
    try {
      const report = await readPackageJsonFile(packageRoot, reportPath, "redaction_report");
      if (report.decision !== "publishable") {
        issues.push(`redaction_report_not_publishable:${reportPath}`);
      }
      if (report.summary?.blocked_findings !== 0) {
        issues.push(`redaction_report_blocked_findings:${reportPath}`);
      }
      if (report.summary?.review_required !== false) {
        issues.push(`redaction_report_review_required:${reportPath}`);
      }
      if ((report.summary?.suppressed_records ?? 0) !== 0) {
        issues.push(`redaction_report_suppressed_records:${reportPath}`);
      }
      if (!fileHashes.has(report.output_hash)) {
        issues.push(`redaction_report_output_hash_mismatch:${reportPath}`);
      }
    } catch (error) {
      issues.push(error.message);
    }
  }

  return [...new Set(issues)];
}

function buildHfDatasetReadme(manifest) {
  const files = Array.isArray(manifest.files) ? manifest.files : [];
  const dataFiles = files.filter((file) => file.media_type === "application/jsonl");
  const totalRows = files.reduce((sum, file) => sum + (Number.isInteger(file.row_count) ? file.row_count : 0), 0);
  const totalBytes = files.reduce((sum, file) => sum + (Number.isInteger(file.bytes) ? file.bytes : 0), 0);
  const fileRows = files.map(
    (file) =>
      `| ${markdownCell(file.path)} | ${markdownCell(file.media_type)} | ${markdownCell(file.row_count ?? "")} | ${markdownCell(
        file.bytes ?? "",
      )} | ${markdownCell(file.sha256)} |`,
  );
  const dataFileRows = dataFiles.map((file) => `  - split: train\n    path: ${JSON.stringify(file.path)}`);

  return `---
license: ${hfLicenseKey(manifest)}
pretty_name: ${JSON.stringify(manifest.package_id ?? "OD4A public-safe sample")}
tags:
- opendata4all
- ai-interactions
- public-safe
- ${markdownCell(manifest.release_tier ?? "unknown")}
size_categories:
- ${JSON.stringify(hfSizeCategory(totalRows))}
configs:
- config_name: default
  data_files:
${dataFileRows.length > 0 ? dataFileRows.join("\n") : "  - split: train\n    path: \"data/jsonl/events.jsonl\""}
---

# ${markdownCell(manifest.package_id ?? "OD4A Public-Safe Sample")}

This is a local Hugging Face dataset sample generated by \`od4a hf-sample\`.
It is intended for public-safe OD4A fixtures that already passed consent,
redaction, manifest, and release-tier checks.

## Contents

- Package ID: ${markdownCell(manifest.package_id ?? "unknown")}
- Version: ${markdownCell(manifest.version ?? "unknown")}
- Release tier: ${markdownCell(manifest.release_tier ?? "unknown")}
- Validation: ${markdownCell(manifest.validation?.status ?? "unknown")}
- JSONL rows: ${totalRows}
- Bytes: ${totalBytes}

| Path | Media type | Rows | Bytes | SHA-256 |
| --- | --- | ---: | ---: | --- |
${fileRows.length > 0 ? fileRows.join("\n") : "| None recorded. |  |  |  |"}

## Consent And Redaction

Consent receipts:

${markdownList(manifest.consent_receipts)}

Redaction reports:

${markdownList(manifest.redaction_reports)}

## Safety Notes

- This sample is generated locally and is not an upload or publication action.
- The generator refuses local-review, controlled, failed-validation, and raw-data
  packages.
- The dataset card does not include raw interaction text.
`;
}

async function assertEmptyOrMissingDirectory(targetRoot) {
  let entries = [];
  try {
    entries = await readdir(targetRoot);
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }
  if (entries.length > 0) {
    throw new CliExit(1, [`Refusing to write Hugging Face sample into non-empty directory: ${targetRoot}`]);
  }
}

async function copyPackageFile(packageRoot, targetRoot, relativePath) {
  const sourcePath = resolvePackageFile(packageRoot, relativePath, "package_file");
  const targetPath = resolve(targetRoot, relativePath);

  await mkdir(dirname(targetPath), { recursive: true });
  await copyFile(sourcePath, targetPath);
}

async function materializeHfDatasetDirectory(packageRoot, targetRoot, manifest, { requireEmpty } = { requireEmpty: true }) {
  if (requireEmpty) {
    await assertEmptyOrMissingDirectory(targetRoot);
  }
  await mkdir(targetRoot, { recursive: true });

  const copiedPaths = new Set([
    "metadata/manifest.json",
    ...(Array.isArray(manifest.files) ? manifest.files.map((file) => file.path) : []),
    ...(Array.isArray(manifest.consent_receipts) ? manifest.consent_receipts : []),
    ...(Array.isArray(manifest.redaction_reports) ? manifest.redaction_reports : []),
    ...(await listPackageSignatureFiles(packageRoot)),
  ]);

  for (const relativePath of [...copiedPaths].sort()) {
    await copyPackageFile(packageRoot, targetRoot, relativePath);
  }

  await writeFile(resolve(targetRoot, "README.md"), buildHfDatasetReadme(manifest));

  return copiedPaths;
}

function printHfIssues(kind, issues) {
  console.log(`${kind}: failed`);
  console.log(`Issues: ${issues.length}`);
  for (const issue of issues) {
    console.log(`- ${issue}`);
  }
}

export async function writeHfSample(packageDir, outputDir) {
  const packageRoot = resolve(process.cwd(), packageDir);
  const targetRoot = resolve(process.cwd(), outputDir);
  const { manifest, manifestHash } = await readPackageManifest(packageDir);
  const issues = await validateHfSamplePackage(packageRoot, manifest, manifestHash);

  if (issues.length > 0) {
    printHfIssues("Hugging Face sample validation", issues);
    throw new CliExit(1);
  }

  const copiedPaths = await materializeHfDatasetDirectory(packageRoot, targetRoot, manifest, { requireEmpty: true });

  console.log(`Wrote Hugging Face sample to ${targetRoot}`);
  console.log(`Release tier: ${manifest.release_tier}`);
  console.log(`Files copied: ${copiedPaths.size}`);
}

function requireOptionValue(option, index, values) {
  if (index + 1 >= values.length || values[index + 1].startsWith("--")) {
    throw new CliExit(1, [`${option} requires a value`, PUBLISH_HF_USAGE]);
  }
  return values[index + 1];
}

function parsePublishHfArgs(values) {
  const options = {
    packageDir: ".",
    repo: undefined,
    branch: "main",
    dryRun: false,
    yes: false,
  };

  let index = 0;
  if (values[index] && !values[index].startsWith("--")) {
    options.packageDir = values[index];
    index += 1;
  }

  while (index < values.length) {
    const value = values[index];
    switch (value) {
      case "--repo":
        options.repo = requireOptionValue(value, index, values);
        index += 2;
        break;
      case "--branch":
        options.branch = requireOptionValue(value, index, values);
        index += 2;
        break;
      case "--dry-run":
        options.dryRun = true;
        index += 1;
        break;
      case "--yes":
        options.yes = true;
        index += 1;
        break;
      case "--private":
        throw new CliExit(1, [
          "publish-hf only supports public Hugging Face dataset uploads. Use controlled-access workflows for non-public data.",
        ]);
      default:
        throw new CliExit(1, [`Unknown publish-hf option: ${value}`, PUBLISH_HF_USAGE]);
    }
  }

  if (!options.repo) {
    throw new CliExit(1, ["publish-hf requires --repo <namespace/dataset>", PUBLISH_HF_USAGE]);
  }

  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(options.repo)) {
    throw new CliExit(1, [
      "publish-hf --repo must look like <namespace>/<dataset> and contain only letters, numbers, '.', '_', and '-'",
    ]);
  }

  if (!/^[A-Za-z0-9._/-]+$/.test(options.branch) || options.branch.includes("..")) {
    throw new CliExit(1, ["publish-hf --branch contains unsupported characters"]);
  }

  return options;
}

function hfDatasetUrl(repoId) {
  return `https://huggingface.co/datasets/${repoId}`;
}

function hfTokenFromEnv() {
  return process.env.HF_TOKEN || process.env.HUGGINGFACE_TOKEN || "";
}

function runProcess(commandName, commandArgs, options = {}) {
  const result = spawnSync(commandName, commandArgs, {
    cwd: options.cwd ?? process.cwd(),
    env: options.env ?? process.env,
    encoding: "utf8",
  });

  if (result.error) {
    throw new CliExit(1, [result.error.message]);
  }

  if (result.status !== 0) {
    let message;
    if (result.stderr.trim()) {
      message = result.stderr.trim();
    } else if (result.stdout.trim()) {
      message = result.stdout.trim();
    } else {
      message = `${commandName} ${commandArgs.join(" ")} failed`;
    }
    throw new CliExit(result.status ?? 1, [message]);
  }

  return result;
}

function gitArgs(args) {
  return ["-c", "credential.helper=", ...args];
}

function trackedGitFiles(repoRoot, env) {
  const output = runProcess("git", gitArgs(["ls-files", "-z"]), { cwd: repoRoot, env }).stdout;
  return output.split("\0").filter((path) => path.length > 0).sort();
}

function assertNoUnexpectedHfFiles(repoRoot, allowedPaths, env) {
  const allowed = new Set([".gitattributes", "README.md", ...allowedPaths]);
  const unexpected = trackedGitFiles(repoRoot, env).filter((path) => !allowed.has(path));

  if (unexpected.length === 0) {
    return;
  }

  const messages = [
    "Refusing to publish into a Hugging Face dataset repo with tracked files outside the OD4A public package set.",
    "Create an empty dataset repo, remove the extra files manually, or publish to a different repo.",
    "Unexpected tracked files:",
    ...unexpected.slice(0, 25).map((path) => `- ${path}`),
  ];
  if (unexpected.length > 25) {
    messages.push(`- ... ${unexpected.length - 25} more`);
  }
  throw new CliExit(1, messages);
}

async function responseText(response) {
  try {
    return await response.text();
  } catch {
    return "";
  }
}

async function authenticatedHfName(token) {
  const response = await fetch("https://huggingface.co/api/whoami-v2", {
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  if (!response.ok) {
    return "";
  }

  try {
    const profile = await response.json();
    return typeof profile.name === "string" ? profile.name : "";
  } catch {
    return "";
  }
}

async function assertPublicHfDatasetRepo(repoId, token) {
  const response = await fetch(`https://huggingface.co/api/datasets/${repoId}`, {
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  if (!response.ok) {
    const text = await responseText(response);
    const messages = [`Unable to verify Hugging Face dataset repo ${repoId}: HTTP ${response.status}`];
    if (text.trim()) {
      messages.push(text.trim().slice(0, 1000));
    }
    throw new CliExit(1, messages);
  }

  const info = await response.json();
  if (info.private === true || (info.gated !== undefined && info.gated !== false)) {
    throw new CliExit(1, [`Refusing to publish: Hugging Face dataset repo ${repoId} is not fully public.`]);
  }
}

async function createPublicHfDatasetRepo(repoId, token) {
  const [namespace, name] = repoId.split("/");
  const authenticatedName = await authenticatedHfName(token);
  const body = {
    name,
    type: "dataset",
    private: false,
  };

  if (authenticatedName !== namespace) {
    body.organization = namespace;
  }

  const response = await fetch("https://huggingface.co/api/repos/create", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });

  if (response.status !== 409 && !response.ok) {
    const text = await responseText(response);
    const messages = [`Unable to create or access Hugging Face dataset repo ${repoId}: HTTP ${response.status}`];
    if (text.trim()) {
      messages.push(text.trim().slice(0, 1000));
    }
    throw new CliExit(1, messages);
  }

  await assertPublicHfDatasetRepo(repoId, token);
}

async function writeGitAskpassScript(directory) {
  const scriptPath = resolve(directory, "hf-git-askpass.sh");
  await writeFile(
    scriptPath,
    [
      "#!/bin/sh",
      "case \"$1\" in",
      "  *Username*) printf '%s\\n' \"${HF_USERNAME:-__token__}\" ;;",
      "  *Password*) printf '%s\\n' \"${HF_TOKEN:-$HUGGINGFACE_TOKEN}\" ;;",
      "  *) printf '\\n' ;;",
      "esac",
      "",
    ].join("\n"),
  );
  await chmod(scriptPath, 0o700);
  return scriptPath;
}

export async function publishHf(rawArgs) {
  const options = parsePublishHfArgs(rawArgs);
  const packageRoot = resolve(process.cwd(), options.packageDir);
  const { manifest, manifestHash } = await readPackageManifest(options.packageDir);
  const issues = await validateHfSamplePackage(packageRoot, manifest, manifestHash);

  if (issues.length > 0) {
    printHfIssues("Hugging Face public publish validation", issues);
    throw new CliExit(1);
  }

  const copiedPaths = new Set([
    "metadata/manifest.json",
    ...(Array.isArray(manifest.files) ? manifest.files.map((file) => file.path) : []),
    ...(Array.isArray(manifest.consent_receipts) ? manifest.consent_receipts : []),
    ...(Array.isArray(manifest.redaction_reports) ? manifest.redaction_reports : []),
    ...(await listPackageSignatureFiles(packageRoot)),
  ]);

  console.log("Hugging Face public publish: ready");
  console.log(`Repo: ${hfDatasetUrl(options.repo)}`);
  console.log(`Release tier: ${manifest.release_tier}`);
  console.log(`Files to upload: ${copiedPaths.size + 1}`);
  console.log("Access: public");

  if (options.dryRun) {
    console.log("Dry run: no repository created, no files uploaded.");
    return;
  }

  if (!options.yes) {
    throw new CliExit(1, [
      "Refusing to upload without --yes. Re-run with --yes after reviewing the package and consent receipt.",
    ]);
  }

  const token = hfTokenFromEnv();
  if (!token) {
    throw new CliExit(1, [
      "HF_TOKEN or HUGGINGFACE_TOKEN is required for publish-hf uploads. Tokens are read from the environment and never stored in the package.",
    ]);
  }

  await createPublicHfDatasetRepo(options.repo, token);

  const tempRoot = await mkdtemp(join(tmpdir(), "od4a-hf-publish-"));
  try {
    const repoRoot = resolve(tempRoot, "repo");
    const askpassPath = await writeGitAskpassScript(tempRoot);
    const gitEnv = {
      ...process.env,
      HF_TOKEN: token,
      GIT_ASKPASS: askpassPath,
      GIT_TERMINAL_PROMPT: "0",
    };
    const remoteUrl = hfDatasetUrl(options.repo);

    runProcess("git", gitArgs(["clone", remoteUrl, repoRoot]), { env: gitEnv });
    assertNoUnexpectedHfFiles(repoRoot, copiedPaths, gitEnv);
    await materializeHfDatasetDirectory(packageRoot, repoRoot, manifest, { requireEmpty: false });

    const statusBeforeAdd = runProcess("git", gitArgs(["status", "--porcelain"]), { cwd: repoRoot, env: gitEnv }).stdout.trim();
    if (!statusBeforeAdd) {
      console.log("No changes to publish; Hugging Face dataset is already up to date.");
      return;
    }

    runProcess("git", gitArgs(["add", "README.md", ...[...copiedPaths].sort()]), { cwd: repoRoot, env: gitEnv });
    runProcess("git", gitArgs(["config", "user.name", "opendata4all publisher"]), { cwd: repoRoot, env: gitEnv });
    runProcess("git", gitArgs(["config", "user.email", "opendata4all@example.invalid"]), { cwd: repoRoot, env: gitEnv });
    runProcess("git", gitArgs(["commit", "-m", `Publish ${manifest.package_id ?? "OD4A dataset"}`]), { cwd: repoRoot, env: gitEnv });
    runProcess("git", gitArgs(["push", "origin", `HEAD:${options.branch}`]), { cwd: repoRoot, env: gitEnv });

    console.log(`Published public Hugging Face dataset: ${remoteUrl}`);
    console.log(`Branch: ${options.branch}`);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
}
