import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";

import { CliExit, sha256Hex } from "./util.mjs";

export const riskDetectors = [
  {
    label: "secret.private_key",
    severity: "high",
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  },
  {
    label: "secret.openai_api_key",
    severity: "high",
    pattern: /\bsk-[A-Za-z0-9_-]{32,}\b/,
  },
  {
    label: "secret.aws_access_key",
    severity: "high",
    pattern: /\bA[KS]IA[0-9A-Z]{16}\b/,
  },
  {
    label: "secret.github_token",
    severity: "high",
    pattern: /\bgh[pousr]_[A-Za-z0-9_]{30,}\b/,
  },
  {
    label: "secret.github_fine_grained_token",
    severity: "high",
    pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}_[A-Za-z0-9_]{40,}\b/,
  },
  {
    label: "secret.jwt",
    severity: "high",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
  },
  {
    label: "secret.slack_token",
    severity: "high",
    pattern: /\bxox[abopsr]-[A-Za-z0-9-]{10,}\b/,
  },
  {
    label: "secret.stripe_key",
    severity: "high",
    pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  },
  {
    label: "secret.gcp_api_key",
    severity: "high",
    pattern: /\bAIza[A-Za-z0-9_-]{35}\b/,
  },
  {
    label: "secret.azure_storage_key",
    severity: "high",
    pattern: /\bAccountKey=[A-Za-z0-9+/]{60,}={0,2}(?=$|[^A-Za-z0-9+/=])/,
  },
  {
    label: "secret.env_assignment",
    severity: "medium",
    pattern: /\b[A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY)\s*=\s*["']?[^"',\s]{8,}/,
  },
  {
    label: "personal.email",
    severity: "medium",
    pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i,
  },
  {
    label: "personal.ip_address",
    severity: "medium",
    pattern:
      /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/,
  },
  {
    label: "personal.phone_number",
    severity: "medium",
    pattern:
      /(?:\+\d{1,3}[\s.-]+(?:\d{1,4}[\s.-]+){1,4}\d{3,4}|\(\d{3}\)\s*\d{3}[-.\s]\d{4}\b|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b)/,
  },
  {
    label: "private.full_url",
    severity: "medium",
    pattern: /\bhttps?:\/\/[^\s"')\]}]+/i,
  },
  {
    label: "private.local_file_path",
    severity: "medium",
    pattern: /(?:\/Users\/|\/home\/|C:\\Users\\)[^\s"',)]+/,
  },
];

export function collectStringValues(value, values = []) {
  if (typeof value === "string") {
    values.push(value);
    return values;
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      collectStringValues(item, values);
    }
    return values;
  }

  if (value && typeof value === "object") {
    for (const item of Object.values(value)) {
      collectStringValues(item, values);
    }
  }

  return values;
}

function actionForSeverity(severity) {
  return severity === "high" ? "block_export" : "withhold";
}

export async function analyzePackage(packageDir) {
  const sourcePath = resolve(process.cwd(), packageDir, "data", "jsonl", "events.jsonl");

  let contents;
  try {
    contents = await readFile(sourcePath);
  } catch (error) {
    throw new CliExit(1, [`Unable to read JSONL at ${sourcePath}`, error.message]);
  }

  const findings = new Map();
  const physicalLines = contents.toString("utf8").split(/\r?\n/);
  let recordCount = 0;

  for (const [index, line] of physicalLines.entries()) {
    if (line.trim().length === 0) {
      continue;
    }

    recordCount += 1;
    const lineNumber = index + 1;

    let event;
    try {
      event = JSON.parse(line);
    } catch (error) {
      throw new CliExit(1, [`Invalid JSON on line ${lineNumber} of ${sourcePath}`, error.message]);
    }

    for (const text of collectStringValues(event)) {
      for (const detector of riskDetectors) {
        if (!detector.pattern.test(text)) {
          continue;
        }

        const key = `${detector.label}:${lineNumber}`;
        findings.set(key, {
          label: detector.label,
          severity: detector.severity,
          line: lineNumber,
          action: actionForSeverity(detector.severity),
        });
      }
    }
  }

  const sortedFindings = [...findings.values()].sort((left, right) => {
    if (left.line !== right.line) {
      return left.line - right.line;
    }
    return left.label.localeCompare(right.label);
  });

  return {
    sourcePath,
    inputHash: sha256Hex(contents),
    outputHash: sha256Hex(contents),
    recordCount,
    findings: sortedFindings,
  };
}

export async function scanPackage(packageDir) {
  const analysis = await analyzePackage(packageDir);

  console.log(`Scanned ${analysis.recordCount} JSONL records.`);
  console.log(`Findings: ${analysis.findings.length}`);

  for (const finding of analysis.findings) {
    console.log(`- line ${finding.line}: ${finding.label} (${finding.severity})`);
  }

  if (analysis.findings.some((finding) => finding.severity === "high")) {
    throw new CliExit(2);
  }
}

export function buildRedactionReport(analysis) {
  const groupedFindings = new Map();

  for (const finding of analysis.findings) {
    const key = `${finding.label}:${finding.action}`;
    const current = groupedFindings.get(key) ?? {
      class: finding.label,
      action: finding.action,
      count: 0,
      detector: "od4a.deterministic-patterns",
      confidence_bucket: finding.severity === "high" ? "high" : "medium",
    };
    current.count += 1;
    groupedFindings.set(key, current);
  }

  const blockedFindings = analysis.findings.filter((finding) => finding.severity === "high").length;
  const mediumFindings = analysis.findings.filter((finding) => finding.severity === "medium").length;
  const decision = blockedFindings > 0 ? "blocked" : mediumFindings > 0 ? "review_required" : "publishable";

  return {
    schema_version: "0.1.0",
    report_id: `redaction-${analysis.inputHash.slice("sha256:".length, "sha256:".length + 16)}`,
    created_at: new Date().toISOString(),
    policy_version: "od4a-local-risk-scan-0.1.0",
    input_hash: analysis.inputHash,
    output_hash: analysis.outputHash,
    summary: {
      risk_score: blockedFindings > 0 ? 100 : mediumFindings > 0 ? 50 : 0,
      blocked_findings: blockedFindings,
      redacted_findings: 0,
      review_required: decision !== "publishable",
    },
    findings: [...groupedFindings.values()].sort((left, right) => left.class.localeCompare(right.class)),
    decision,
    notes: "Generated by local deterministic scanning. No raw matched values are included.",
  };
}

export async function writeRedactionReport(packageDir, outputPath) {
  const targetPath = outputPath
    ? resolve(process.cwd(), outputPath)
    : resolve(process.cwd(), packageDir, "reports", "redaction-report.json");
  const analysis = await analyzePackage(packageDir);
  const report = buildRedactionReport(analysis);

  await mkdir(dirname(targetPath), { recursive: true });
  await writeFile(targetPath, `${JSON.stringify(report, null, 2)}\n`);

  console.log(`Wrote redaction report to ${targetPath}`);
  console.log(`Decision: ${report.decision}`);
}

export async function previewPackage(packageDir) {
  const analysis = await analyzePackage(packageDir);
  const report = buildRedactionReport(analysis);
  const groupedFindings = new Map();

  for (const finding of analysis.findings) {
    const current = groupedFindings.get(finding.label) ?? {
      label: finding.label,
      severity: finding.severity,
      count: 0,
    };
    current.count += 1;
    groupedFindings.set(finding.label, current);
  }

  console.log(`Package: ${resolve(process.cwd(), packageDir)}`);
  console.log(`Records: ${analysis.recordCount}`);
  console.log(`Findings: ${analysis.findings.length}`);
  console.log(`Decision: ${report.decision}`);
  console.log(`Review required: ${report.summary.review_required ? "yes" : "no"}`);

  for (const finding of [...groupedFindings.values()].sort((left, right) => left.label.localeCompare(right.label))) {
    console.log(`- ${finding.label}: ${finding.count} (${finding.severity})`);
  }
}

export async function validatePackage(packageDir) {
  const analysis = await analyzePackage(packageDir);
  const report = buildRedactionReport(analysis);
  const failed = report.decision === "blocked";

  console.log(`Package validation: ${failed ? "failed" : "passed"}`);
  console.log(`Records: ${analysis.recordCount}`);
  console.log(`Findings: ${analysis.findings.length}`);
  console.log(`Blocked findings: ${report.summary.blocked_findings}`);
  console.log(`Decision: ${report.decision}`);
  console.log(`Review required: ${report.summary.review_required ? "yes" : "no"}`);

  if (failed) {
    throw new CliExit(2);
  }
}
