import { mkdir, readdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { randomBytes } from "node:crypto";

import { CliExit, isObject, isSameOrNestedPath, isStrictIsoTimestamp, sha256Hex } from "./util.mjs";
import {
  actorRoleValues,
  actorTypeValues,
  captureMethodValues,
  consentScopeValues,
  consentStatusValues,
  eventTypeValues,
  partTypeValues,
  redactionActionValues,
  riskSeverityValues,
  safeToolNameValues,
  sourceAdapterNameValues,
  sourceHarnessValues,
  trustLevelValues,
} from "./events.mjs";
import { analyzePackage, riskDetectors } from "./scan.mjs";
import { readCanonicalEvents } from "./package.mjs";

const publicSafeRedactionPolicyVersion = "od4a-public-safe-redaction-0.1.0";
const redactionSuppressionExitCode = 3;
const publicSafeRedactedLevel = "public_safe_redacted";
const hashedIdPattern = /^sha256:[a-f0-9]{64}$/;
const safeTokenPattern = /^[A-Za-z0-9._:-]{1,120}$/;
const eventTypePattern = /^org\.opendata4all\.[a-z0-9_]+\.[a-z0-9_.]+$/;
const jsonPointerPattern = /^(?:|(?:\/[A-Za-z0-9._:-]+|\/[0-9]+)+)$/;
const maxPublicSafeSequence = 1_000_000;
const riskLabelValues = new Set(["synthetic_fixture", ...riskDetectors.map((detector) => detector.label)]);

const confusableCharacters = new Map(
  Object.entries({
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a7": "X",
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c5": "u",
    "\u0445": "x",
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0425": "X",
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
  }),
);

function normalizeForVerification(value) {
  return String(value)
    .normalize("NFKC")
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, "")
    .replace(/[\u0391-\u03c9\u0410-\u044f]/g, (character) => confusableCharacters.get(character) ?? character);
}

function detectorLabelsForText(text) {
  const normalized = normalizeForVerification(text);
  const labels = new Set();

  for (const candidate of [text, normalized]) {
    for (const detector of riskDetectors) {
      if (detector.pattern.test(candidate)) {
        labels.add(detector.label);
      }
    }
  }

  return [...labels].sort();
}

function looksEncodedPayload(value) {
  if (typeof value !== "string" || value.length < 32 || value.startsWith("sha256:")) {
    return false;
  }

  return /^[0-9a-fA-F]{32,}$/.test(value) || /^[A-Za-z0-9+/_-]{32,}={0,2}$/.test(value);
}

function saltedHash(value, salt) {
  return sha256Hex(`${salt}\0${String(value)}`);
}

function copyStringField(source, key, target) {
  if (typeof source?.[key] === "string") {
    target[key] = source[key];
  }
}

function copyNumberField(source, key, target) {
  if (typeof source?.[key] === "number" && Number.isFinite(source[key])) {
    target[key] = source[key];
  }
}

function copyIntegerField(source, key, target) {
  if (Number.isInteger(source?.[key])) {
    target[key] = source[key];
  }
}

function copyBooleanField(source, key, target) {
  if (typeof source?.[key] === "boolean") {
    target[key] = source[key];
  }
}

function copyStringArrayField(source, key, target) {
  if (Array.isArray(source?.[key])) {
    target[key] = source[key].filter((value) => typeof value === "string");
  }
}

function sourcePartText(part) {
  if (typeof part === "string") {
    return part;
  }

  if (isObject(part) && typeof part.text === "string") {
    return part.text;
  }

  return "";
}

function wordCount(text) {
  const trimmed = text.trim();
  return trimmed.length === 0 ? 0 : trimmed.split(/\s+/u).length;
}

function hasCommandField(value) {
  if (Array.isArray(value)) {
    return value.some((item) => hasCommandField(item));
  }

  if (!isObject(value)) {
    return false;
  }

  return Object.entries(value).some(([key, item]) => key === "command" || key === "command_text" || hasCommandField(item));
}

function projectPart(part) {
  const text = sourcePartText(part);
  const projected = {
    type: isObject(part) && partTypeValues.has(part.type) ? part.type : "other",
    char_count: Array.from(text).length,
    word_count: wordCount(text),
    has_text: text.length > 0,
  };

  if (isObject(part) && safeToolNameValues.has(part.tool_name)) {
    projected.tool_name = part.tool_name;
  }

  return projected;
}

function projectData(data) {
  const sourceParts = Array.isArray(data?.parts) ? data.parts : [];

  return {
    part_count: sourceParts.length,
    parts: sourceParts.map((part) => projectPart(part)),
    command_present: hasCommandField(data),
  };
}

function projectEventEnvelope(event, salt) {
  const projected = {};

  copyStringField(event, "schema_version", projected);
  copyStringField(event, "event_type", projected);
  copyStringField(event, "event_time", projected);
  copyStringField(event, "observed_time", projected);
  copyIntegerField(event, "sequence", projected);

  if (typeof event.event_id === "string" && event.event_id.length > 0) {
    projected.event_id = saltedHash(event.event_id, salt);
  }
  if (typeof event.conversation_id === "string" && event.conversation_id.length > 0) {
    projected.conversation_id = saltedHash(event.conversation_id, salt);
  }
  if (typeof event.turn_id === "string" && event.turn_id.length > 0) {
    projected.turn_id = saltedHash(event.turn_id, salt);
  }

  if (isObject(event.source)) {
    projected.source = {};
    for (const key of ["harness", "adapter_name", "capture_method"]) {
      copyStringField(event.source, key, projected.source);
    }
  }

  if (isObject(event.actor)) {
    projected.actor = {};
    copyStringField(event.actor, "type", projected.actor);
    copyStringField(event.actor, "role", projected.actor);
    if (typeof event.actor.pseudonymous_id === "string" && event.actor.pseudonymous_id.length > 0) {
      projected.actor.pseudonymous_id = saltedHash(event.actor.pseudonymous_id, salt);
    }
  }

  if (isObject(event.consent)) {
    projected.consent = {};
    copyStringField(event.consent, "status", projected.consent);
    copyStringArrayField(event.consent, "scope", projected.consent);
    if (typeof event.consent.receipt_id === "string" && event.consent.receipt_id.length > 0) {
      projected.consent.receipt_id = saltedHash(event.consent.receipt_id, salt);
    }
  }

  if (isObject(event.risk)) {
    projected.risk = {};
    copyStringField(event.risk, "severity", projected.risk);
    copyStringArrayField(event.risk, "labels", projected.risk);
    copyNumberField(event.risk, "score", projected.risk);
  }

  if (isObject(event.provenance)) {
    projected.provenance = {};
    copyStringField(event.provenance, "trust_level", projected.provenance);
  }

  projected.redactions = [];
  projected.data = projectData(event.data);

  return projected;
}

function suppressionEventId(event, salt, index) {
  if (isObject(event) && typeof event.event_id === "string" && event.event_id.length > 0) {
    return saltedHash(event.event_id, salt);
  }

  return saltedHash(`record:${index + 1}`, salt);
}

function pushVerifyIssue(issues, issue) {
  if (!issues.includes(issue)) {
    issues.push(issue);
  }
}

function verifyNoDetectorHits(value, path, issues) {
  const labels = detectorLabelsForText(value);
  for (const label of labels) {
    pushVerifyIssue(issues, `detector_hit:${path}:${label}`);
  }
}

function verifyCanonicalString(value, path, issues) {
  if (value !== normalizeForVerification(value)) {
    pushVerifyIssue(issues, `string_not_canonical:${path}`);
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    pushVerifyIssue(issues, `string_control_character:${path}`);
  }
  verifyNoDetectorHits(value, path, issues);
}

function verifyCanonicalEnumString(value, path, issues) {
  if (value !== normalizeForVerification(value)) {
    pushVerifyIssue(issues, `string_not_canonical:${path}`);
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    pushVerifyIssue(issues, `string_control_character:${path}`);
  }
}

function verifyObjectKeys(object, path, allowedKeys, issues) {
  if (!isObject(object)) {
    pushVerifyIssue(issues, `object_required:${path}`);
    return;
  }

  for (const key of Object.keys(object)) {
    verifyCanonicalString(key, `${path || "record"}.<key>`, issues);
    if (!allowedKeys.has(key)) {
      pushVerifyIssue(issues, `unknown_key:${path || "record"}.${key}`);
    }
  }
}

function requireFields(object, path, fields, issues) {
  for (const field of fields) {
    if (!(field in object)) {
      pushVerifyIssue(issues, `missing_required:${path}.${field}`);
    }
  }
}

function verifyToken(value, path, issues) {
  if (typeof value !== "string" || !safeTokenPattern.test(value)) {
    pushVerifyIssue(issues, `safe_token_required:${path}`);
    return;
  }
  verifyCanonicalString(value, path, issues);
  if (looksEncodedPayload(value)) {
    pushVerifyIssue(issues, `encoded_payload_like:${path}`);
  }
}

function verifyEnum(value, path, allowedValues, issues) {
  if (typeof value !== "string") {
    pushVerifyIssue(issues, `enum_invalid:${path}`);
    return;
  }
  verifyCanonicalEnumString(value, path, issues);
  if (!allowedValues.has(value)) {
    pushVerifyIssue(issues, `enum_invalid:${path}`);
  }
}

function verifyHashedId(value, path, issues) {
  if (typeof value !== "string" || !hashedIdPattern.test(value)) {
    pushVerifyIssue(issues, `hashed_id_required:${path}`);
    return;
  }
  verifyCanonicalString(value, path, issues);
}

function verifyTimestamp(value, path, issues) {
  if (!isStrictIsoTimestamp(value)) {
    pushVerifyIssue(issues, `timestamp_invalid:${path}`);
    return;
  }
  verifyCanonicalString(value, path, issues);
}

function verifyNumber(value, path, { integer = false, min = -Infinity, max = Infinity } = {}, issues) {
  const valid = integer ? Number.isInteger(value) : typeof value === "number" && Number.isFinite(value);
  if (!valid || value < min || value > max) {
    pushVerifyIssue(issues, `number_invalid:${path}`);
  }
}

function verifyStringArray(value, path, issues) {
  if (!Array.isArray(value)) {
    pushVerifyIssue(issues, `array_required:${path}`);
    return;
  }

  for (const [index, item] of value.entries()) {
    verifyToken(item, `${path}.${index}`, issues);
  }
}

function verifyEnumArray(value, path, allowedValues, issues) {
  if (!Array.isArray(value)) {
    pushVerifyIssue(issues, `array_required:${path}`);
    return;
  }

  for (const [index, item] of value.entries()) {
    verifyEnum(item, `${path}.${index}`, allowedValues, issues);
  }
}

function verifyRedactions(value, issues) {
  if (!Array.isArray(value)) {
    pushVerifyIssue(issues, "array_required:redactions");
    return;
  }

  for (const [index, annotation] of value.entries()) {
    const path = `redactions.${index}`;
    verifyObjectKeys(
      annotation,
      path,
      new Set(["target", "class", "action", "detector", "confidence", "reversible"]),
      issues,
    );
    requireFields(annotation, path, ["target", "class", "action"], issues);
    if ("target" in annotation) {
      if (typeof annotation.target !== "string" || !jsonPointerPattern.test(annotation.target)) {
        pushVerifyIssue(issues, `json_pointer_invalid:${path}.target`);
      } else {
        verifyCanonicalString(annotation.target, `${path}.target`, issues);
      }
    }
    if ("class" in annotation) {
      verifyToken(annotation.class, `${path}.class`, issues);
    }
    if ("action" in annotation) {
      verifyEnum(annotation.action, `${path}.action`, redactionActionValues, issues);
    }
    if ("detector" in annotation) {
      verifyToken(annotation.detector, `${path}.detector`, issues);
    }
    if ("confidence" in annotation) {
      verifyNumber(annotation.confidence, `${path}.confidence`, { min: 0, max: 1 }, issues);
    }
    if ("reversible" in annotation && typeof annotation.reversible !== "boolean") {
      pushVerifyIssue(issues, `boolean_required:${path}.reversible`);
    }
  }
}

function verifyData(value, issues) {
  verifyObjectKeys(value, "data", new Set(["part_count", "parts", "command_present", "content_release_level", "raw_data_capable"]), issues);
  requireFields(value, "data", ["part_count", "parts", "command_present", "content_release_level", "raw_data_capable"], issues);
  verifyNumber(value.part_count, "data.part_count", { integer: true, min: 0 }, issues);
  if (!Array.isArray(value.parts)) {
    pushVerifyIssue(issues, "array_required:data.parts");
  } else {
    if (value.parts.length !== value.part_count) {
      pushVerifyIssue(issues, "part_count_mismatch:data.parts");
    }
    for (const [index, part] of value.parts.entries()) {
      const path = `data.parts.${index}`;
      verifyObjectKeys(part, path, new Set(["type", "char_count", "word_count", "has_text", "tool_name"]), issues);
      requireFields(part, path, ["type", "char_count", "word_count", "has_text"], issues);
      verifyEnum(part.type, `${path}.type`, partTypeValues, issues);
      verifyNumber(part.char_count, `${path}.char_count`, { integer: true, min: 0 }, issues);
      verifyNumber(part.word_count, `${path}.word_count`, { integer: true, min: 0 }, issues);
      if (typeof part.has_text !== "boolean") {
        pushVerifyIssue(issues, `boolean_required:${path}.has_text`);
      }
      if ("tool_name" in part) {
        verifyEnum(part.tool_name, `${path}.tool_name`, safeToolNameValues, issues);
      }
    }
  }
  if (typeof value.command_present !== "boolean") {
    pushVerifyIssue(issues, "boolean_required:data.command_present");
  }
  if (value.content_release_level !== publicSafeRedactedLevel) {
    pushVerifyIssue(issues, "public_safe_release_level_required:data.content_release_level");
  }
  if (value.raw_data_capable !== false) {
    pushVerifyIssue(issues, "raw_data_capable_false_required:data.raw_data_capable");
  }
}

function verifyProjectedRecord(record) {
  const issues = [];
  verifyObjectKeys(
    record,
    "record",
    new Set([
      "schema_version",
      "event_id",
      "event_type",
      "event_time",
      "observed_time",
      "source",
      "conversation_id",
      "turn_id",
      "sequence",
      "actor",
      "consent",
      "risk",
      "provenance",
      "redactions",
      "data",
    ]),
    issues,
  );
  requireFields(
    record,
    "record",
    [
      "schema_version",
      "event_id",
      "event_type",
      "event_time",
      "source",
      "conversation_id",
      "sequence",
      "actor",
      "consent",
      "risk",
      "provenance",
      "data",
    ],
    issues,
  );

  if (record.schema_version !== "0.1.0") {
    pushVerifyIssue(issues, "schema_version_invalid");
  }
  verifyHashedId(record.event_id, "event_id", issues);
  if (typeof record.event_type !== "string" || !eventTypePattern.test(record.event_type)) {
    pushVerifyIssue(issues, "event_type_invalid");
  } else {
    verifyEnum(record.event_type, "event_type", eventTypeValues, issues);
  }
  verifyTimestamp(record.event_time, "event_time", issues);
  if ("observed_time" in record) {
    verifyTimestamp(record.observed_time, "observed_time", issues);
  }
  verifyHashedId(record.conversation_id, "conversation_id", issues);
  if ("turn_id" in record) {
    verifyHashedId(record.turn_id, "turn_id", issues);
  }
  verifyNumber(record.sequence, "sequence", { integer: true, min: 0, max: maxPublicSafeSequence }, issues);

  verifyObjectKeys(
    record.source,
    "source",
    new Set(["harness", "adapter_name", "capture_method"]),
    issues,
  );
  requireFields(record.source ?? {}, "source", ["harness", "adapter_name"], issues);
  if ("harness" in (record.source ?? {})) {
    verifyEnum(record.source.harness, "source.harness", sourceHarnessValues, issues);
  }
  if ("adapter_name" in (record.source ?? {})) {
    verifyEnum(record.source.adapter_name, "source.adapter_name", sourceAdapterNameValues, issues);
  }
  if ("capture_method" in (record.source ?? {})) {
    verifyEnum(record.source.capture_method, "source.capture_method", captureMethodValues, issues);
  }

  verifyObjectKeys(record.actor, "actor", new Set(["type", "role", "pseudonymous_id"]), issues);
  requireFields(record.actor ?? {}, "actor", ["type"], issues);
  if ("type" in (record.actor ?? {})) {
    verifyEnum(record.actor.type, "actor.type", actorTypeValues, issues);
  }
  if ("role" in (record.actor ?? {})) {
    verifyEnum(record.actor.role, "actor.role", actorRoleValues, issues);
  }
  if ("pseudonymous_id" in (record.actor ?? {})) {
    verifyHashedId(record.actor.pseudonymous_id, "actor.pseudonymous_id", issues);
  }

  verifyObjectKeys(record.consent, "consent", new Set(["status", "scope", "receipt_id"]), issues);
  requireFields(record.consent ?? {}, "consent", ["status", "scope", "receipt_id"], issues);
  if ("status" in (record.consent ?? {})) {
    verifyEnum(record.consent.status, "consent.status", consentStatusValues, issues);
  }
  verifyEnumArray(record.consent?.scope, "consent.scope", consentScopeValues, issues);
  if ("receipt_id" in (record.consent ?? {})) {
    verifyHashedId(record.consent.receipt_id, "consent.receipt_id", issues);
  }

  verifyObjectKeys(record.risk, "risk", new Set(["severity", "labels", "score"]), issues);
  requireFields(record.risk ?? {}, "risk", ["severity", "labels"], issues);
  if ("severity" in (record.risk ?? {})) {
    verifyEnum(record.risk.severity, "risk.severity", riskSeverityValues, issues);
  }
  verifyEnumArray(record.risk?.labels, "risk.labels", riskLabelValues, issues);
  if ("score" in (record.risk ?? {})) {
    verifyNumber(record.risk.score, "risk.score", { min: 0, max: 100 }, issues);
  }

  verifyObjectKeys(record.provenance, "provenance", new Set(["trust_level"]), issues);
  requireFields(record.provenance ?? {}, "provenance", ["trust_level"], issues);
  if ("trust_level" in (record.provenance ?? {})) {
    verifyEnum(record.provenance.trust_level, "provenance.trust_level", trustLevelValues, issues);
  }

  verifyRedactions(record.redactions, issues);
  verifyData(record.data, issues);
  return issues;
}

function projectPublicSafeEvent(event, salt, index) {
  if (!isObject(event)) {
    return {
      suppression: {
        event_id: suppressionEventId(event, salt, index),
        reason: "record_not_object",
      },
    };
  }

  const candidate = projectEventEnvelope(event, salt);
  const flagged = {
    ...candidate,
    data: {
      ...candidate.data,
      content_release_level: publicSafeRedactedLevel,
      raw_data_capable: false,
    },
  };
  const issues = verifyProjectedRecord(flagged);

  if (issues.length > 0) {
    return {
      suppression: {
        event_id: suppressionEventId(event, salt, index),
        reason: "verification_failed",
        vector: issues.slice(0, 8).join("|"),
      },
    };
  }

  return { event: flagged };
}

function buildAllowlistRedactionReport({ inputAnalysis, outputText, projectedCount, suppressions }) {
  const decision = projectedCount > 0 ? "publishable" : "blocked";
  const findings =
    suppressions.length > 0
      ? [
          {
            class: "record.suppressed",
            action: "suppress_record",
            count: suppressions.length,
            confidence_bucket: "manual",
          },
        ]
      : [];

  return {
    schema_version: "0.1.0",
    report_id: `redaction-${inputAnalysis.inputHash.slice("sha256:".length, "sha256:".length + 16)}`,
    created_at: new Date().toISOString(),
    policy_version: publicSafeRedactionPolicyVersion,
    input_hash: inputAnalysis.inputHash,
    output_hash: sha256Hex(Buffer.from(outputText, "utf8")),
    summary: {
      risk_score: decision === "blocked" ? 100 : suppressions.length > 0 ? 25 : 0,
      blocked_findings: decision === "blocked" ? suppressions.length : 0,
      redacted_findings: 0,
      suppressed_records: suppressions.length,
      review_required: suppressions.length > 0 || decision !== "publishable",
    },
    findings,
    suppressions,
    decision,
    notes: "Generated by od4a redact allowlist projection. Raw content is dropped; no masked donor text is included.",
  };
}

async function assertEmptyOrMissingRedactionDirectory(targetRoot) {
  let entries;
  try {
    entries = await readdir(targetRoot);
  } catch (error) {
    if (error.code === "ENOENT") {
      return;
    }
    if (error.code === "ENOTDIR") {
      throw new CliExit(1, [`Refusing to redact into non-directory path: ${targetRoot}`]);
    }
    throw error;
  }

  if (entries.length > 0) {
    throw new CliExit(1, [`Refusing to redact into non-empty directory: ${targetRoot}`]);
  }
}

async function writeRedactedPackageScaffold(targetRoot) {
  await mkdir(resolve(targetRoot, "data", "jsonl"), { recursive: true });
  await mkdir(resolve(targetRoot, "metadata"), { recursive: true });
  await mkdir(resolve(targetRoot, "receipts"), { recursive: true });
  await mkdir(resolve(targetRoot, "reports"), { recursive: true });
  await mkdir(resolve(targetRoot, "signatures"), { recursive: true });

  await writeFile(
    resolve(targetRoot, "README.md"),
    [
      "# OD4A Redacted Package",
      "",
      "This package was generated locally by `od4a redact`.",
      "The canonical JSONL is an allowlisted projection containing derived facts only.",
      "It is not a publication action and still requires consent, validation, and release review before sharing.",
      "",
    ].join("\n"),
  );

  for (const relativePath of [
    ["metadata", ".gitkeep"],
    ["receipts", ".gitkeep"],
    ["signatures", ".gitkeep"],
  ]) {
    await writeFile(resolve(targetRoot, ...relativePath), "");
  }
}

export async function redactPackage(sourceDir, outputDir) {
  const sourceRoot = resolve(process.cwd(), sourceDir);
  const targetRoot = resolve(process.cwd(), outputDir);

  if (isSameOrNestedPath(sourceRoot, targetRoot)) {
    throw new CliExit(1, ["Refusing to write a redacted package inside the source package directory."]);
  }

  await assertEmptyOrMissingRedactionDirectory(targetRoot);

  const { events } = await readCanonicalEvents(sourceRoot);
  const inputAnalysis = await analyzePackage(sourceRoot);
  const salt = randomBytes(32).toString("hex");
  const redactedEvents = [];
  const suppressions = [];

  for (const [index, event] of events.entries()) {
    const projected = projectPublicSafeEvent(event, salt, index);
    if (projected.event) {
      redactedEvents.push(projected.event);
    } else {
      suppressions.push(projected.suppression);
    }
  }

  await writeRedactedPackageScaffold(targetRoot);
  const targetEventsPath = resolve(targetRoot, "data", "jsonl", "events.jsonl");
  const outputText = redactedEvents.length > 0 ? `${redactedEvents.map((event) => JSON.stringify(event)).join("\n")}\n` : "";
  await writeFile(targetEventsPath, outputText);

  const report = buildAllowlistRedactionReport({
    inputAnalysis,
    outputText,
    projectedCount: redactedEvents.length,
    suppressions,
  });
  const reportPath = resolve(targetRoot, "reports", "redaction-report.json");
  await writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`);

  console.log(`Wrote redacted package to ${targetRoot}`);
  console.log(`Records read: ${events.length}`);
  console.log(`Records projected: ${redactedEvents.length}`);
  console.log(`Records suppressed: ${suppressions.length}`);
  console.log(`Decision: ${report.decision}`);
  console.log("Raw content handling: dropped by allowlist projection");

  if (suppressions.length > 0) {
    throw new CliExit(redactionSuppressionExitCode);
  }
}
