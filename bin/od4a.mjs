#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

import { CliExit } from "../lib/util.mjs";
import {
  importJsonl,
  importOpenAiApiLog,
  importCodexHookLog,
  importClaudeCodeHookLog,
} from "../lib/adapters.mjs";
import {
  initPackage,
  exportJsonl,
  writePackageManifest,
  writeDatasetCard,
  writeDerivedTables,
  inspectPackage,
} from "../lib/package.mjs";
import { redactPackage } from "../lib/redact.mjs";
import { scanPackage, writeRedactionReport, previewPackage, validatePackage } from "../lib/scan.mjs";
import { writeHfSample, publishHf } from "../lib/hf.mjs";
import { writeConsentDraft, validateConsentCommand, withdrawConsentCommand, activateConsentCommand } from "../lib/consent.mjs";
import { validateEventsCommand } from "../lib/event-validation.mjs";
import { keygenCommand, signPackageCommand, verifySignatureCommand } from "../lib/sign.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const args = process.argv.slice(2);
const command = args[0] ?? "help";

// The repository check scripts (and the examples they validate) ship in the
// git checkout, not in the npm package. Fail with a clear message instead of
// a module-resolution error when they are absent.
function assertRepositoryScriptsPresent(scriptPaths) {
  if (scriptPaths.every((scriptPath) => existsSync(scriptPath))) {
    return;
  }
  console.error("od4a validate commands require the opendata4all git checkout.");
  console.error("The repository check scripts and example fixtures are not shipped in the npm package.");
  console.error("Clone https://github.com/DermotOBrien-EC/opendata4all-toolkit and run npm run validate there.");
  process.exit(1);
}

function runNodeScript(scriptPath) {
  assertRepositoryScriptsPresent([scriptPath]);
  const result = spawnSync(process.execPath, [scriptPath], {
    cwd: root,
    stdio: "inherit",
  });

  if (result.error) {
    console.error(result.error.message);
    process.exit(1);
  }

  process.exit(result.status ?? 1);
}

function runNodeScripts(scriptPaths) {
  assertRepositoryScriptsPresent(scriptPaths);
  for (const scriptPath of scriptPaths) {
    const result = spawnSync(process.execPath, [scriptPath], {
      cwd: root,
      stdio: "inherit",
    });

    if (result.error) {
      console.error(result.error.message);
      process.exit(1);
    }

    if (result.status !== 0) {
      process.exit(result.status ?? 1);
    }
  }

  process.exit(0);
}

function printHelp() {
  console.log(`opendata4all

Usage:
  od4a init [package-dir]
  od4a import <source-jsonl> [package-dir]
  od4a import-openai-api <app-log-jsonl> [package-dir]
  od4a import-codex-hook <hook-jsonl> [package-dir]
  od4a import-claude-code-hook <hook-jsonl> [package-dir]
  od4a export [package-dir] [output-jsonl]
  od4a redact <source-package-dir> <output-package-dir>
  od4a manifest [package-dir]
  od4a dataset-card [package-dir] [output-md]
  od4a hf-sample [package-dir] [output-dir]
  od4a publish-hf [package-dir] --repo <namespace/dataset> [--branch <name>] [--dry-run] [--yes]
  od4a derive-tables [package-dir] [output-dir]
  od4a scan [package-dir]
  od4a report [package-dir] [output-json]
  od4a preview [package-dir]
  od4a validate-package [package-dir]
  od4a validate-events [package-dir]
  od4a consent-draft [package-dir] [output-json]
  od4a validate-consent <receipt-json> [package-dir]
  od4a activate-consent <receipt-json> [package-dir] --withdrawal-url <url> | --withdrawal-email <email>
  od4a withdraw-consent <receipt-json> [output-json]
  od4a keygen <private-key-path>
  od4a sign [package-dir] --key <private-key-path>
  od4a verify-signature [package-dir] [--key <public-key-path>]
  od4a validate
  od4a validate-schemas
  od4a validate-versions
  od4a validate-examples
  od4a validate-secrets
  od4a validate-policy
  od4a validate-templates
  od4a inspect [package-dir]
  od4a help

Current commands are intentionally narrow. The initial CLI only performs local
package scaffolding, JSONL import/export, first adapter normalization, risk
scanning, redacted package export, redaction reporting, preview summaries, fail-closed package
validation, local manifest and dataset-card generation, draft consent receipt
generation, consent validation, withdrawal records, ed25519 package signing and
verification, local Hugging Face sample materialization, explicit public
Hugging Face dataset publishing, raw-text-free derived table generation, and
manifest inspection.
`);
}

try {
  switch (command) {
    case "init":
      await initPackage(args[1] ?? "od4a-package");
      break;
    case "import":
      if (args.length < 2) {
        console.error("Usage: od4a import <source-jsonl> [package-dir]");
        process.exit(1);
      }
      await importJsonl(args[1], args[2] ?? ".");
      break;
    case "import-openai-api":
      if (args.length < 2) {
        console.error("Usage: od4a import-openai-api <app-log-jsonl> [package-dir]");
        process.exit(1);
      }
      await importOpenAiApiLog(args[1], args[2] ?? ".");
      break;
    case "import-codex-hook":
      if (args.length < 2) {
        console.error("Usage: od4a import-codex-hook <hook-jsonl> [package-dir]");
        process.exit(1);
      }
      await importCodexHookLog(args[1], args[2] ?? ".");
      break;
    case "import-claude-code-hook":
      if (args.length < 2) {
        console.error("Usage: od4a import-claude-code-hook <hook-jsonl> [package-dir]");
        process.exit(1);
      }
      await importClaudeCodeHookLog(args[1], args[2] ?? ".");
      break;
    case "export":
      await exportJsonl(args[1] ?? ".", args[2]);
      break;
    case "redact":
      if (args.length < 3) {
        console.error("Usage: od4a redact <source-package-dir> <output-package-dir>");
        process.exit(1);
      }
      await redactPackage(args[1], args[2]);
      break;
    case "manifest":
      await writePackageManifest(args[1] ?? ".");
      break;
    case "dataset-card":
      await writeDatasetCard(args[1] ?? ".", args[2]);
      break;
    case "hf-sample":
      await writeHfSample(args[1] ?? ".", args[2] ?? "hf-sample");
      break;
    case "publish-hf":
      await publishHf(args.slice(1));
      break;
    case "derive-tables":
      await writeDerivedTables(args[1] ?? ".", args[2]);
      break;
    case "scan":
      await scanPackage(args[1] ?? ".");
      break;
    case "report":
      await writeRedactionReport(args[1] ?? ".", args[2]);
      break;
    case "preview":
      await previewPackage(args[1] ?? ".");
      break;
    case "validate-package":
      await validatePackage(args[1] ?? ".");
      break;
    case "validate-events":
      await validateEventsCommand(args[1] ?? ".");
      break;
    case "consent-draft":
      await writeConsentDraft(args[1] ?? ".", args[2]);
      break;
    case "validate-consent":
      await validateConsentCommand(args[1], args[2]);
      break;
    case "activate-consent":
      await activateConsentCommand(args.slice(1));
      break;
    case "withdraw-consent":
      await withdrawConsentCommand(args[1], args[2]);
      break;
    case "keygen":
      await keygenCommand(args[1]);
      break;
    case "sign":
      await signPackageCommand(args.slice(1));
      break;
    case "verify-signature":
      await verifySignatureCommand(args.slice(1));
      break;
    case "validate":
      // Runs every repository check except the CLI regression suite, which
      // spawns this CLI and would recurse.
      runNodeScripts([
        resolve(root, "scripts", "check-schemas.mjs"),
        resolve(root, "scripts", "check-schema-versions.mjs"),
        resolve(root, "scripts", "check-examples.mjs"),
        resolve(root, "scripts", "check-repo-secrets.mjs"),
        resolve(root, "scripts", "check-repo-policy.mjs"),
        resolve(root, "scripts", "check-policy-templates.mjs"),
      ]);
      break;
    case "validate-schemas":
      runNodeScript(resolve(root, "scripts", "check-schemas.mjs"));
      break;
    case "validate-versions":
      runNodeScript(resolve(root, "scripts", "check-schema-versions.mjs"));
      break;
    case "validate-examples":
      runNodeScript(resolve(root, "scripts", "check-examples.mjs"));
      break;
    case "validate-secrets":
      runNodeScript(resolve(root, "scripts", "check-repo-secrets.mjs"));
      break;
    case "validate-policy":
      runNodeScript(resolve(root, "scripts", "check-repo-policy.mjs"));
      break;
    case "validate-templates":
      runNodeScript(resolve(root, "scripts", "check-policy-templates.mjs"));
      break;
    case "inspect":
      await inspectPackage(args[1] ?? ".");
      break;
    case "help":
    case "--help":
    case "-h":
      printHelp();
      break;
    default:
      console.error(`Unknown command: ${command}`);
      printHelp();
      process.exit(1);
  }
} catch (error) {
  if (error instanceof CliExit) {
    for (const message of error.messages) {
      console.error(message);
    }
    process.exit(error.exitCode);
  }
  throw error;
}
