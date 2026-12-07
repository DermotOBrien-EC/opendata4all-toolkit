// Structural validation of canonical events against the published
// interaction-event schema (schemas/interaction-event.schema.json), hand-rolled
// to keep the project dependency-free. This mirrors the schema's envelope
// contract for ALL canonical events, raw or redacted — it is intentionally
// looser than lib/redact.mjs's projected-record verifier, which enforces the
// public-safe shape only. Keep the two in sync with the schema file when the
// schema changes. Issue codes name keys and paths, never values, so output
// stays free of raw donated data.

import { CliExit, isObject, isNonEmptyString, isStrictIsoTimestamp } from "./util.mjs";
import { readCanonicalEvents } from "./package.mjs";
import {
  actorTypeValues,
  captureMethodValues,
  consentStatusValues,
  partTypeValues,
  redactionActionValues,
  riskSeverityValues,
  safeToolNameValues,
  trustLevelValues,
} from "./events.mjs";

const eventTypePattern = /^org\.opendata4all\.[a-z0-9_]+\.[a-z0-9_.]+$/;
// Timestamps use the shared strict ISO validator from util.mjs — the same
// form the redaction verifier accepts, so raw and projected events agree. It
// is intentionally stricter than JSON Schema "format: date-time" (uppercase
// T/Z only) and rejects impossible calendar dates that Date.parse rolls over.
const contentReleaseLevelValues = new Set([
  "raw_local_review",
  "redacted_text",
  "public_safe_redacted",
  "controlled_research_summary",
]);

const topLevelKeys = new Set([
  "schema_version",
  "event_id",
  "event_type",
  "event_time",
  "observed_time",
  "source",
  "trace",
  "conversation_id",
  "turn_id",
  "sequence",
  "actor",
  "consent",
  "risk",
  "redactions",
  "provenance",
  "data",
  "extensions",
]);
const requiredTopLevelKeys = [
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
];

function pushIssue(issues, code) {
  if (!issues.includes(code)) {
    issues.push(code);
  }
}

function checkAllowedKeys(object, path, allowedKeys, issues) {
  for (const key of Object.keys(object)) {
    if (!allowedKeys.has(key)) {
      pushIssue(issues, `unknown_key:${path}.${key}`);
    }
  }
}

function checkString(value, path, issues) {
  if (typeof value !== "string") {
    pushIssue(issues, `string_required:${path}`);
  }
}

function checkNonEmptyString(value, path, issues) {
  if (!isNonEmptyString(value)) {
    pushIssue(issues, `non_empty_string_required:${path}`);
  }
}

function checkEnum(value, path, allowedValues, issues) {
  if (typeof value !== "string" || !allowedValues.has(value)) {
    pushIssue(issues, `enum_invalid:${path}`);
  }
}

function checkBoolean(value, path, issues) {
  if (typeof value !== "boolean") {
    pushIssue(issues, `boolean_required:${path}`);
  }
}

function checkInteger(value, path, { min = -Infinity } = {}, issues) {
  if (!Number.isInteger(value) || value < min) {
    pushIssue(issues, `number_invalid:${path}`);
  }
}

function checkNumber(value, path, { min = -Infinity, max = Infinity } = {}, issues) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max) {
    pushIssue(issues, `number_invalid:${path}`);
  }
}

function checkTimestamp(value, path, issues) {
  if (!isStrictIsoTimestamp(value)) {
    pushIssue(issues, `timestamp_invalid:${path}`);
  }
}

function checkUniqueStringArray(value, path, issues) {
  if (!Array.isArray(value)) {
    pushIssue(issues, `array_required:${path}`);
    return;
  }

  for (const [index, item] of value.entries()) {
    checkString(item, `${path}.${index}`, issues);
  }

  if (new Set(value).size !== value.length) {
    pushIssue(issues, `array_items_not_unique:${path}`);
  }
}

function checkSource(source, issues) {
  if (!isObject(source)) {
    pushIssue(issues, "object_required:source");
    return;
  }

  checkAllowedKeys(
    source,
    "source",
    new Set(["harness", "harness_kind", "harness_version", "adapter_name", "adapter_version", "capture_method"]),
    issues,
  );
  checkNonEmptyString(source.harness, "source.harness", issues);
  checkNonEmptyString(source.adapter_name, "source.adapter_name", issues);
  if ("harness_kind" in source) {
    checkString(source.harness_kind, "source.harness_kind", issues);
  }
  if ("harness_version" in source) {
    checkString(source.harness_version, "source.harness_version", issues);
  }
  if ("adapter_version" in source) {
    checkNonEmptyString(source.adapter_version, "source.adapter_version", issues);
  }
  if ("capture_method" in source) {
    checkEnum(source.capture_method, "source.capture_method", captureMethodValues, issues);
  }
}

function checkTrace(trace, issues) {
  if (!isObject(trace)) {
    pushIssue(issues, "object_required:trace");
    return;
  }

  checkAllowedKeys(trace, "trace", new Set(["trace_id", "span_id", "parent_span_id", "traceparent"]), issues);
  for (const key of ["trace_id", "span_id", "traceparent"]) {
    if (key in trace) {
      checkString(trace[key], `trace.${key}`, issues);
    }
  }
  if ("parent_span_id" in trace && trace.parent_span_id !== null) {
    checkString(trace.parent_span_id, "trace.parent_span_id", issues);
  }
}

function checkActor(actor, issues) {
  if (!isObject(actor)) {
    pushIssue(issues, "object_required:actor");
    return;
  }

  checkAllowedKeys(actor, "actor", new Set(["type", "role", "pseudonymous_id"]), issues);
  if (!("type" in actor)) {
    pushIssue(issues, "missing_required:actor.type");
  } else {
    checkEnum(actor.type, "actor.type", actorTypeValues, issues);
  }
  if ("role" in actor) {
    checkString(actor.role, "actor.role", issues);
  }
  if ("pseudonymous_id" in actor) {
    checkString(actor.pseudonymous_id, "actor.pseudonymous_id", issues);
  }
}

function checkConsent(consent, issues) {
  if (!isObject(consent)) {
    pushIssue(issues, "object_required:consent");
    return;
  }

  checkAllowedKeys(consent, "consent", new Set(["status", "scope", "receipt_id", "policy_version"]), issues);
  for (const field of ["status", "scope", "receipt_id"]) {
    if (!(field in consent)) {
      pushIssue(issues, `missing_required:consent.${field}`);
    }
  }
  if ("status" in consent) {
    checkEnum(consent.status, "consent.status", consentStatusValues, issues);
  }
  if ("scope" in consent) {
    checkUniqueStringArray(consent.scope, "consent.scope", issues);
  }
  if ("receipt_id" in consent) {
    checkString(consent.receipt_id, "consent.receipt_id", issues);
  }
  if ("policy_version" in consent) {
    checkString(consent.policy_version, "consent.policy_version", issues);
  }
}

function checkRisk(risk, issues) {
  if (!isObject(risk)) {
    pushIssue(issues, "object_required:risk");
    return;
  }

  checkAllowedKeys(risk, "risk", new Set(["severity", "labels", "score"]), issues);
  for (const field of ["severity", "labels"]) {
    if (!(field in risk)) {
      pushIssue(issues, `missing_required:risk.${field}`);
    }
  }
  if ("severity" in risk) {
    checkEnum(risk.severity, "risk.severity", riskSeverityValues, issues);
  }
  if ("labels" in risk) {
    checkUniqueStringArray(risk.labels, "risk.labels", issues);
  }
  if ("score" in risk) {
    checkNumber(risk.score, "risk.score", { min: 0, max: 100 }, issues);
  }
}

function checkRedactions(redactions, issues) {
  if (!Array.isArray(redactions)) {
    pushIssue(issues, "array_required:redactions");
    return;
  }

  for (const [index, annotation] of redactions.entries()) {
    const path = `redactions.${index}`;
    if (!isObject(annotation)) {
      pushIssue(issues, `object_required:${path}`);
      continue;
    }

    checkAllowedKeys(
      annotation,
      path,
      new Set(["target", "class", "action", "detector", "confidence", "reversible"]),
      issues,
    );
    for (const field of ["target", "class", "action"]) {
      if (!(field in annotation)) {
        pushIssue(issues, `missing_required:${path}.${field}`);
      }
    }
    if ("target" in annotation) {
      checkString(annotation.target, `${path}.target`, issues);
    }
    if ("class" in annotation) {
      checkString(annotation.class, `${path}.class`, issues);
    }
    if ("action" in annotation) {
      checkEnum(annotation.action, `${path}.action`, redactionActionValues, issues);
    }
    if ("detector" in annotation) {
      checkString(annotation.detector, `${path}.detector`, issues);
    }
    if ("confidence" in annotation) {
      checkNumber(annotation.confidence, `${path}.confidence`, { min: 0, max: 1 }, issues);
    }
    if ("reversible" in annotation) {
      checkBoolean(annotation.reversible, `${path}.reversible`, issues);
    }
  }
}

function checkProvenance(provenance, issues) {
  if (!isObject(provenance)) {
    pushIssue(issues, "object_required:provenance");
    return;
  }

  checkAllowedKeys(provenance, "provenance", new Set(["raw_source_hash", "normalization_run_id", "trust_level"]), issues);
  if (!("trust_level" in provenance)) {
    pushIssue(issues, "missing_required:provenance.trust_level");
  } else {
    checkEnum(provenance.trust_level, "provenance.trust_level", trustLevelValues, issues);
  }
  if ("raw_source_hash" in provenance && provenance.raw_source_hash !== null) {
    checkString(provenance.raw_source_hash, "provenance.raw_source_hash", issues);
  }
  if ("normalization_run_id" in provenance) {
    checkString(provenance.normalization_run_id, "provenance.normalization_run_id", issues);
  }
}

function checkParts(parts, issues) {
  if (!Array.isArray(parts)) {
    pushIssue(issues, "array_required:data.parts");
    return;
  }

  for (const [index, part] of parts.entries()) {
    const path = `data.parts.${index}`;
    if (!isObject(part)) {
      pushIssue(issues, `object_required:${path}`);
      continue;
    }

    checkAllowedKeys(
      part,
      path,
      new Set(["type", "text", "char_count", "word_count", "has_text", "tool_name"]),
      issues,
    );
    if (!("type" in part)) {
      pushIssue(issues, `missing_required:${path}.type`);
    } else {
      checkEnum(part.type, `${path}.type`, partTypeValues, issues);
    }
    if ("text" in part) {
      checkString(part.text, `${path}.text`, issues);
    }
    if ("char_count" in part) {
      checkInteger(part.char_count, `${path}.char_count`, { min: 0 }, issues);
    }
    if ("word_count" in part) {
      checkInteger(part.word_count, `${path}.word_count`, { min: 0 }, issues);
    }
    if ("has_text" in part) {
      checkBoolean(part.has_text, `${path}.has_text`, issues);
    }
    if ("tool_name" in part) {
      checkEnum(part.tool_name, `${path}.tool_name`, safeToolNameValues, issues);
    }
  }
}

function checkData(data, issues) {
  if (!isObject(data)) {
    pushIssue(issues, "object_required:data");
    return;
  }

  // The schema allows additional data properties; only declared ones are typed.
  if ("part_count" in data) {
    checkInteger(data.part_count, "data.part_count", { min: 0 }, issues);
  }
  if ("parts" in data) {
    checkParts(data.parts, issues);
  }
  if ("command_present" in data) {
    checkBoolean(data.command_present, "data.command_present", issues);
  }
  if ("content_release_level" in data) {
    checkEnum(data.content_release_level, "data.content_release_level", contentReleaseLevelValues, issues);
  }
  if ("raw_data_capable" in data) {
    checkBoolean(data.raw_data_capable, "data.raw_data_capable", issues);
  }
}

export function validateEventEnvelope(event) {
  if (!isObject(event)) {
    return ["record_not_object"];
  }

  const issues = [];

  checkAllowedKeys(event, "record", topLevelKeys, issues);
  for (const field of requiredTopLevelKeys) {
    if (!(field in event)) {
      pushIssue(issues, `missing_required:record.${field}`);
    }
  }

  if ("schema_version" in event && event.schema_version !== "0.1.0") {
    pushIssue(issues, "schema_version_invalid");
  }
  if ("event_id" in event) {
    checkNonEmptyString(event.event_id, "event_id", issues);
  }
  if ("event_type" in event && (typeof event.event_type !== "string" || !eventTypePattern.test(event.event_type))) {
    pushIssue(issues, "event_type_invalid");
  }
  if ("event_time" in event) {
    checkTimestamp(event.event_time, "event_time", issues);
  }
  if ("observed_time" in event) {
    checkTimestamp(event.observed_time, "observed_time", issues);
  }
  if ("conversation_id" in event) {
    checkNonEmptyString(event.conversation_id, "conversation_id", issues);
  }
  if ("turn_id" in event) {
    checkString(event.turn_id, "turn_id", issues);
  }
  if ("sequence" in event) {
    checkInteger(event.sequence, "sequence", { min: 0 }, issues);
  }
  if ("source" in event) {
    checkSource(event.source, issues);
  }
  if ("trace" in event) {
    checkTrace(event.trace, issues);
  }
  if ("actor" in event) {
    checkActor(event.actor, issues);
  }
  if ("consent" in event) {
    checkConsent(event.consent, issues);
  }
  if ("risk" in event) {
    checkRisk(event.risk, issues);
  }
  if ("redactions" in event) {
    checkRedactions(event.redactions, issues);
  }
  if ("provenance" in event) {
    checkProvenance(event.provenance, issues);
  }
  if ("data" in event) {
    checkData(event.data, issues);
  }
  if ("extensions" in event && !isObject(event.extensions)) {
    pushIssue(issues, "object_required:extensions");
  }

  return issues;
}

const maxPrintedIssues = 50;

export async function validateEventsCommand(packageDir) {
  const { events } = await readCanonicalEvents(packageDir);
  const issues = [];
  const firstRecordByEventId = new Map();

  for (const [index, event] of events.entries()) {
    const recordLabel = `record ${index + 1}`;

    for (const issue of validateEventEnvelope(event)) {
      issues.push(`${recordLabel}: ${issue}`);
    }

    if (isObject(event) && isNonEmptyString(event.event_id)) {
      const firstRecord = firstRecordByEventId.get(event.event_id);
      if (firstRecord !== undefined) {
        issues.push(`${recordLabel}: duplicate_event_id:first_seen_record_${firstRecord}`);
      } else {
        firstRecordByEventId.set(event.event_id, index + 1);
      }
    }
  }

  console.log(`Event validation: ${issues.length === 0 ? "passed" : "failed"}`);
  console.log(`Events: ${events.length}`);
  console.log(`Issues: ${issues.length}`);
  for (const issue of issues.slice(0, maxPrintedIssues)) {
    console.log(`- ${issue}`);
  }
  if (issues.length > maxPrintedIssues) {
    console.log(`- ... ${issues.length - maxPrintedIssues} more`);
  }

  if (issues.length > 0) {
    throw new CliExit(1);
  }
}
