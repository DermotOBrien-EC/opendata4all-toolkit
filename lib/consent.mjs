import { mkdir, readdir, realpath, writeFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";

import {
  CliExit,
  hasNonEmptyArray,
  hasOnlyNonBlankStrings,
  isNonEmptyString,
  isObject,
  isSameOrNestedPath,
  readJsonFile,
  readPackageJsonFile,
} from "./util.mjs";
import { readPackageManifest } from "./package.mjs";

export const terminalConsentStatuses = new Set(["withdrawn", "deleted", "expired", "superseded"]);

// Sweep every entry under receipts/ at any depth. Withdrawal records written
// into a nested directory or with a non-.json name must still block
// publication, so the walk is fail-closed: every regular file (except
// .gitkeep placeholders) is treated as a receipt, and anything that is not a
// plain file or directory (symlinks, sockets) is flagged instead of skipped.
async function listReceiptDirectoryEntries(packageRoot) {
  const files = [];
  const issues = [];

  async function walk(directoryPath, relativePrefix) {
    let entries;
    try {
      entries = await readdir(directoryPath, { withFileTypes: true });
    } catch (error) {
      if (error.code === "ENOENT" && relativePrefix === "receipts") {
        return;
      }
      throw error;
    }

    for (const entry of entries) {
      const relativePath = `${relativePrefix}/${entry.name}`;
      if (entry.isDirectory()) {
        await walk(resolve(directoryPath, entry.name), relativePath);
      } else if (entry.isFile()) {
        if (entry.name === ".gitkeep") {
          continue;
        }
        files.push(relativePath);
      } else {
        issues.push(`consent_receipt_unexpected_entry:${relativePath}`);
      }
    }
  }

  await walk(resolve(packageRoot, "receipts"), "receipts");
  return { files: files.sort(), issues };
}

export async function consentReceiptDirectoryIssues(packageRoot, manifest) {
  const listedReceipts = new Set(Array.isArray(manifest.consent_receipts) ? manifest.consent_receipts : []);
  const { files: receiptPaths, issues } = await listReceiptDirectoryEntries(packageRoot);

  for (const receiptPath of receiptPaths) {
    let receipt;
    try {
      receipt = await readPackageJsonFile(packageRoot, receiptPath, "consent_receipt");
    } catch (error) {
      issues.push(error.message);
      continue;
    }

    if (!isObject(receipt)) {
      issues.push(`consent_receipt_object_required:${receiptPath}`);
      continue;
    }

    if (terminalConsentStatuses.has(receipt.status) || isObject(receipt.tombstone)) {
      issues.push(`terminal_consent_receipt_present:${receiptPath}`);
      continue;
    }

    if (!listedReceipts.has(receiptPath) && receipt.status !== "draft") {
      issues.push(`consent_receipt_not_in_manifest:${receiptPath}`);
    }
  }

  return issues;
}

function recipientClassesForReleaseTier(releaseTier) {
  switch (releaseTier) {
    case "public_release":
      return ["public"];
    case "controlled_research":
      return ["data_access_committee", "approved_researchers"];
    case "reproducibility_snapshot":
      return ["approved_researchers"];
    default:
      return ["project_steward"];
  }
}

function consentReleaseTier(releaseTier) {
  return ["local_review", "controlled_research", "public_release", "reproducibility_snapshot"].includes(releaseTier)
    ? releaseTier
    : "local_review";
}

function consentAdapters(manifest) {
  if (Array.isArray(manifest.source_adapters) && manifest.source_adapters.length > 0) {
    return manifest.source_adapters.map((adapter) => ({
      name: adapter.name ?? "TODO: adapter name",
      version: adapter.version ?? "TODO: adapter version",
      ...(adapter.capture_method ? { capture_method: adapter.capture_method } : {}),
    }));
  }

  return [
    {
      name: "TODO: adapter name",
      version: "TODO: adapter version",
    },
  ];
}

function buildConsentDraft(packageDir, manifest, manifestHash) {
  const releaseTier = consentReleaseTier(manifest.release_tier);

  return {
    schema_version: "0.1.0",
    receipt_id: `consent-draft-${manifestHash.slice("sha256:".length, "sha256:".length + 16)}`,
    created_at: new Date().toISOString(),
    notice_version: "od4a-consent-notice-draft-0.1.0",
    controller: {
      name: manifest.publisher?.name ?? "TODO: controller name",
      contact: manifest.publisher?.contact ?? "TODO: controller contact",
    },
    source_scope: {
      sources: [manifest.package_id ?? packageDir],
      adapters: consentAdapters(manifest),
      project_scope: [packageDir],
      time_scope: {
        mode: "one_time",
      },
    },
    data_classes: ["ai_interaction_records"],
    purposes: ["open_ai_research"],
    recipient_classes: recipientClassesForReleaseTier(releaseTier),
    release_tier: releaseTier,
    redaction_policy_version: "od4a-local-risk-scan-0.1.0",
    package_manifest_hash: manifestHash,
    retention: {
      class: "until_withdrawn",
    },
    withdrawal: {
      method: "TODO: add withdrawal URL or email before activation",
    },
    status: "draft",
  };
}

export async function writeConsentDraft(packageDir, outputPath) {
  const targetPath = outputPath
    ? resolve(process.cwd(), outputPath)
    : resolve(process.cwd(), packageDir, "receipts", "consent-draft.json");
  const { manifest, manifestHash } = await readPackageManifest(packageDir);
  const draft = buildConsentDraft(packageDir, manifest, manifestHash);

  await mkdir(dirname(targetPath), { recursive: true });
  await writeFile(targetPath, `${JSON.stringify(draft, null, 2)}\n`);

  console.log(`Wrote draft consent receipt to ${targetPath}`);
  console.log(`Status: ${draft.status}`);
  console.log(`Package manifest hash: ${draft.package_manifest_hash}`);
}

function pushIssue(issues, code) {
  if (!issues.includes(code)) {
    issues.push(code);
  }
}

const consentRecipientClasses = new Set([
  "project_steward",
  "data_access_committee",
  "approved_researchers",
  "approved_processors",
  "public",
  "other_named_recipients",
]);

function validateConsentTimeScope(timeScope, receipt, issues) {
  if (!timeScope || typeof timeScope !== "object") {
    pushIssue(issues, "source_scope.time_scope_required");
    return;
  }

  if (!["one_time", "fixed_range", "rolling_with_expiry"].includes(timeScope.mode)) {
    pushIssue(issues, "source_scope.time_scope.mode_invalid");
    return;
  }

  if (timeScope.mode === "one_time" && !isNonEmptyString(receipt.package_manifest_hash)) {
    pushIssue(issues, "package_manifest_hash_required_for_one_time");
  }

  if (timeScope.mode === "fixed_range" && (!isNonEmptyString(timeScope.from) || !isNonEmptyString(timeScope.to))) {
    pushIssue(issues, "source_scope.time_scope.fixed_range_required");
  }

  const hasExpiry = isNonEmptyString(timeScope.expires_at);
  const hasRange = isNonEmptyString(timeScope.from) && isNonEmptyString(timeScope.to);
  if (timeScope.mode === "rolling_with_expiry" && !hasExpiry && !hasRange) {
    pushIssue(issues, "source_scope.time_scope.rolling_boundary_required");
  }
}

export function validateConsentReceipt(receipt, expectedManifestHash) {
  const issues = [];
  const activeStatuses = ["active", "withdrawn", "deleted", "expired", "superseded"];
  const terminalStatuses = ["withdrawn", "deleted", "expired", "superseded"];

  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return ["receipt_object_required"];
  }

  if (receipt.schema_version !== "0.1.0") {
    pushIssue(issues, "schema_version_invalid");
  }
  for (const field of ["receipt_id", "created_at", "notice_version", "status"]) {
    if (!isNonEmptyString(receipt[field])) {
      pushIssue(issues, `${field}_required`);
    }
  }

  if (!["draft", ...activeStatuses].includes(receipt.status)) {
    pushIssue(issues, "status_invalid");
  }

  if (!receipt.controller || !isNonEmptyString(receipt.controller.name) || !isNonEmptyString(receipt.controller.contact)) {
    pushIssue(issues, "controller_required");
  }

  if (!receipt.source_scope || typeof receipt.source_scope !== "object") {
    pushIssue(issues, "source_scope_required");
  } else {
    if (!hasNonEmptyArray(receipt.source_scope.sources)) {
      pushIssue(issues, "source_scope.sources_required");
    } else if (!hasOnlyNonBlankStrings(receipt.source_scope.sources)) {
      pushIssue(issues, "source_scope.sources_values_required");
    }
    if (!hasNonEmptyArray(receipt.source_scope.adapters)) {
      pushIssue(issues, "source_scope.adapters_required");
    } else if (
      receipt.source_scope.adapters.some((adapter) => !isNonEmptyString(adapter?.name) || !isNonEmptyString(adapter?.version))
    ) {
      pushIssue(issues, "source_scope.adapters_metadata_required");
    }
    validateConsentTimeScope(receipt.source_scope.time_scope, receipt, issues);
  }

  for (const field of ["data_classes", "purposes"]) {
    if (!hasNonEmptyArray(receipt[field])) {
      pushIssue(issues, `${field}_required`);
    } else if (!hasOnlyNonBlankStrings(receipt[field])) {
      pushIssue(issues, `${field}_values_required`);
    }
  }

  if (!hasNonEmptyArray(receipt.recipient_classes)) {
    pushIssue(issues, "recipient_classes_required");
  } else if (receipt.recipient_classes.some((recipientClass) => !consentRecipientClasses.has(recipientClass))) {
    pushIssue(issues, "recipient_classes_invalid");
  }

  if (!["local_review", "controlled_research", "public_release", "reproducibility_snapshot"].includes(receipt.release_tier)) {
    pushIssue(issues, "release_tier_invalid");
  }

  if (!receipt.retention || !["delete_after_review", "fixed_period", "until_withdrawn", "archival"].includes(receipt.retention.class)) {
    pushIssue(issues, "retention.class_invalid");
  } else if (receipt.retention.class === "fixed_period" && !isNonEmptyString(receipt.retention.expires_at)) {
    pushIssue(issues, "retention.expires_at_required");
  }

  if (!receipt.withdrawal || !isNonEmptyString(receipt.withdrawal.method)) {
    pushIssue(issues, "withdrawal.method_required");
  } else if (activeStatuses.includes(receipt.status) && !isNonEmptyString(receipt.withdrawal.url) && !isNonEmptyString(receipt.withdrawal.email)) {
    pushIssue(issues, "withdrawal_path_required_for_active_consent");
  }

  if (activeStatuses.includes(receipt.status) && !isNonEmptyString(receipt.package_manifest_hash)) {
    pushIssue(issues, "package_manifest_hash_required_for_active_consent");
  }

  if (expectedManifestHash && receipt.package_manifest_hash !== expectedManifestHash) {
    pushIssue(issues, "package_manifest_hash_mismatch");
  }

  if (terminalStatuses.includes(receipt.status)) {
    if (!receipt.tombstone || typeof receipt.tombstone !== "object") {
      pushIssue(issues, "tombstone_required_for_terminal_consent");
    } else {
      if (!isNonEmptyString(receipt.tombstone.created_at)) {
        pushIssue(issues, "tombstone.created_at_required");
      }
      if (!["draft", "active", "withdrawn", "deleted", "expired", "superseded"].includes(receipt.tombstone.previous_status)) {
        pushIssue(issues, "tombstone.previous_status_invalid");
      }
      if (
        ![
          "user_withdrawal",
          "deletion_request",
          "retention_expired",
          "superseded",
          "administrative_correction",
          "other",
        ].includes(receipt.tombstone.reason_class)
      ) {
        pushIssue(issues, "tombstone.reason_class_invalid");
      }
    }
  }

  return issues;
}

const ACTIVATE_CONSENT_USAGE =
  "Usage: od4a activate-consent <receipt-json> [package-dir] (--withdrawal-url <url> and/or --withdrawal-email <email>)";

function parseActivateConsentArgs(values) {
  const options = { receiptPath: undefined, packageDir: ".", withdrawalUrl: undefined, withdrawalEmail: undefined };

  let index = 0;
  const positionals = [];
  while (index < values.length) {
    const value = values[index];
    if (value === "--withdrawal-url" || value === "--withdrawal-email") {
      if (index + 1 >= values.length || values[index + 1].startsWith("--")) {
        throw new CliExit(1, [`${value} requires a value`, ACTIVATE_CONSENT_USAGE]);
      }
      if (value === "--withdrawal-url") {
        options.withdrawalUrl = values[index + 1];
      } else {
        options.withdrawalEmail = values[index + 1];
      }
      index += 2;
    } else if (value.startsWith("--")) {
      throw new CliExit(1, [`Unknown activate-consent option: ${value}`, ACTIVATE_CONSENT_USAGE]);
    } else {
      positionals.push(value);
      index += 1;
    }
  }

  if (positionals.length === 0 || positionals.length > 2) {
    throw new CliExit(1, [ACTIVATE_CONSENT_USAGE]);
  }
  options.receiptPath = positionals[0];
  if (positionals.length === 2) {
    options.packageDir = positionals[1];
  }

  if (!isNonEmptyString(options.withdrawalUrl) && !isNonEmptyString(options.withdrawalEmail)) {
    throw new CliExit(1, [
      "activate-consent requires an actionable withdrawal path: --withdrawal-url and/or --withdrawal-email",
      ACTIVATE_CONSENT_USAGE,
    ]);
  }

  return options;
}

// Activation is the affirmative user action the consent model requires: it
// turns a draft receipt into an active one bound to the exact current
// manifest bytes, with an actionable withdrawal path. It deliberately does
// NOT change consent scope: a draft whose release tier no longer matches the
// manifest must be regenerated with consent-draft, not silently upgraded.
export async function activateConsentCommand(rawArgs) {
  const options = parseActivateConsentArgs(rawArgs);
  const resolvedReceiptPath = resolve(process.cwd(), options.receiptPath);
  const receipt = await readJsonFile(resolvedReceiptPath, "consent receipt");
  const { manifest, manifestHash } = await readPackageManifest(options.packageDir);

  const preflightIssues = [];
  if (!isObject(receipt)) {
    preflightIssues.push("receipt_object_required");
  } else {
    if (receipt.status !== "draft") {
      preflightIssues.push("draft_status_required_for_activation");
    }
    if (receipt.release_tier !== consentReleaseTier(manifest.release_tier)) {
      preflightIssues.push("release_tier_mismatch_regenerate_draft");
    }
  }

  if (preflightIssues.length > 0) {
    console.log("Consent activation: failed");
    console.log(`Issues: ${preflightIssues.length}`);
    for (const issue of preflightIssues) {
      console.log(`- ${issue}`);
    }
    throw new CliExit(1);
  }

  const activated = {
    ...receipt,
    status: "active",
    package_manifest_hash: manifestHash,
    withdrawal: {
      method: options.withdrawalUrl ? "url" : "email",
      ...(options.withdrawalUrl ? { url: options.withdrawalUrl } : {}),
      ...(options.withdrawalEmail ? { email: options.withdrawalEmail } : {}),
    },
  };

  const issues = validateConsentReceipt(activated, manifestHash);
  if (issues.length > 0) {
    console.log("Consent activation: failed");
    console.log(`Issues: ${issues.length}`);
    for (const issue of issues) {
      console.log(`- ${issue}`);
    }
    throw new CliExit(1);
  }

  await writeFile(resolvedReceiptPath, `${JSON.stringify(activated, null, 2)}\n`);

  console.log(`Activated consent receipt at ${resolvedReceiptPath}`);
  console.log("Status: active");
  console.log(`Package manifest hash: ${manifestHash}`);
  console.log(`Withdrawal: ${[activated.withdrawal.url, activated.withdrawal.email].filter(Boolean).join(", ")}`);
  console.log("Re-sign the package before publishing: signatures cover the exact receipt bytes.");
}

export async function validateConsentCommand(receiptPath, packageDir) {
  if (!receiptPath) {
    throw new CliExit(1, ["Usage: od4a validate-consent <receipt-json> [package-dir]"]);
  }

  const resolvedReceiptPath = resolve(process.cwd(), receiptPath);
  const receipt = await readJsonFile(resolvedReceiptPath, "consent receipt");
  const expectedManifestHash = packageDir ? (await readPackageManifest(packageDir)).manifestHash : null;
  const issues = validateConsentReceipt(receipt, expectedManifestHash);

  console.log(`Consent validation: ${issues.length === 0 ? "passed" : "failed"}`);
  console.log(`Issues: ${issues.length}`);
  for (const issue of issues) {
    console.log(`- ${issue}`);
  }

  if (issues.length > 0) {
    throw new CliExit(1);
  }
}

function safeFilePart(value) {
  return String(value || "consent").replace(/[^A-Za-z0-9._-]/g, "_");
}

function nearestReceiptsDirectory(filePath) {
  let current = dirname(filePath);
  while (true) {
    if (basename(current) === "receipts") {
      return current;
    }
    const parent = dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
}

// Resolve symlinks before comparing paths (macOS /var/folders vs
// /private/var/folders). The target may not exist yet, so canonicalize its
// deepest existing ancestor and re-attach the remainder.
async function canonicalizePath(targetPath) {
  const suffix = [];
  let current = targetPath;
  while (true) {
    try {
      const realPath = await realpath(current);
      return suffix.length === 0 ? realPath : resolve(realPath, ...suffix.reverse());
    } catch (error) {
      if (error.code !== "ENOENT") {
        throw error;
      }
      suffix.push(basename(current));
      const parent = dirname(current);
      if (parent === current) {
        return targetPath;
      }
      current = parent;
    }
  }
}

export async function withdrawConsentCommand(receiptPath, outputPath) {
  if (!receiptPath) {
    throw new CliExit(1, ["Usage: od4a withdraw-consent <receipt-json> [output-json]"]);
  }

  const resolvedReceiptPath = resolve(process.cwd(), receiptPath);
  const receipt = await readJsonFile(resolvedReceiptPath, "consent receipt");
  const preflightIssues = validateConsentReceipt(receipt, null);

  if (preflightIssues.length > 0) {
    console.log("Consent withdrawal: failed");
    console.log(`Issues: ${preflightIssues.length}`);
    for (const issue of preflightIssues) {
      console.log(`- ${issue}`);
    }
    throw new CliExit(1);
  }

  if (receipt.status !== "active") {
    console.log("Consent withdrawal: failed");
    console.log("Issues: 1");
    console.log("- active_status_required_for_withdrawal");
    throw new CliExit(1);
  }

  const withdrawn = {
    ...receipt,
    receipt_id: `${receipt.receipt_id}-withdrawn`,
    status: "withdrawn",
    tombstone: {
      created_at: new Date().toISOString(),
      previous_status: receipt.status,
      reason_class: "user_withdrawal",
      deletion_scope: "future_processing_only",
    },
  };
  const targetPath = outputPath
    ? resolve(process.cwd(), outputPath)
    : resolve(dirname(resolvedReceiptPath), `${safeFilePart(withdrawn.receipt_id)}.json`);

  // Publish gates only sweep the package receipts directory. When the source
  // receipt lives under a receipts/ directory, a withdrawal record written
  // anywhere else would silently fail to block publication, so refuse.
  const receiptsDirectory = nearestReceiptsDirectory(await canonicalizePath(resolvedReceiptPath));
  if (receiptsDirectory && !isSameOrNestedPath(receiptsDirectory, await canonicalizePath(targetPath))) {
    console.log("Consent withdrawal: failed");
    console.log("Issues: 1");
    console.log("- withdrawal_output_outside_receipts_directory");
    console.log(`Write the withdrawal record under ${receiptsDirectory} so package publish gates can see it.`);
    throw new CliExit(1);
  }

  await mkdir(dirname(targetPath), { recursive: true });
  await writeFile(targetPath, `${JSON.stringify(withdrawn, null, 2)}\n`);

  console.log(`Wrote withdrawn consent receipt to ${targetPath}`);
  console.log(`Status: ${withdrawn.status}`);
  console.log(`Previous status: ${withdrawn.tombstone.previous_status}`);
  console.log(`Reason class: ${withdrawn.tombstone.reason_class}`);
}
