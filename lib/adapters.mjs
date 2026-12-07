import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

import {
  CliExit,
  firstString,
  isNonEmptyString,
  jsonlLines,
  normalizeTimestamp,
  sha256Digest,
  sha256Hex,
} from "./util.mjs";
import { eventTypeRegistry } from "./events.mjs";

// Each package holds exactly one imported source. Refuse to clobber a canonical
// JSONL that already has content.
async function assertCanonicalJsonlWritable(destinationPath) {
  let existing;
  try {
    existing = await readFile(destinationPath);
  } catch (error) {
    if (error.code === "ENOENT") {
      return;
    }
    throw error;
  }

  if (jsonlLines(existing).length > 0) {
    throw new CliExit(1, [
      `Refusing to overwrite existing canonical JSONL at ${destinationPath}`,
      "Each package holds one imported source. Initialize a new package with od4a init, or remove the existing events file explicitly first.",
    ]);
  }
}

export async function importJsonl(sourcePath, targetDir) {
  const inputPath = resolve(process.cwd(), sourcePath);
  const packageRoot = resolve(process.cwd(), targetDir);
  const destinationPath = resolve(packageRoot, "data", "jsonl", "events.jsonl");
  await assertCanonicalJsonlWritable(destinationPath);

  let contents;
  try {
    contents = await readFile(inputPath);
  } catch (error) {
    throw new CliExit(1, [`Unable to read input JSONL at ${inputPath}`, error.message]);
  }

  const text = contents.toString("utf8");
  const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
  if (lines.length === 0) {
    throw new CliExit(1, ["Input JSONL is empty"]);
  }

  for (const [index, line] of lines.entries()) {
    try {
      JSON.parse(line);
    } catch (error) {
      throw new CliExit(1, [`Invalid JSON on line ${index + 1} of ${inputPath}`, error.message]);
    }
  }

  await mkdir(resolve(packageRoot, "data", "jsonl"), { recursive: true });
  await writeFile(destinationPath, contents);

  console.log(`Imported ${lines.length} JSONL records to ${destinationPath}`);
}

function requireEventTime(value, lineNumber, inputPath) {
  if (value) {
    return value;
  }

  throw new CliExit(1, [
    `Missing or unparseable timestamp on line ${lineNumber} of ${inputPath}`,
    "od4a does not fabricate event times. Add a parseable timestamp to the source record before importing.",
  ]);
}

function hookEventTime(record) {
  return normalizeTimestamp(record.timestamp ?? record.created_at ?? record.time);
}

function textFromOpenAiValue(value) {
  if (typeof value === "string") {
    return value;
  }

  if (Array.isArray(value)) {
    return value
      .map((item) => textFromOpenAiValue(item))
      .filter((text) => text.length > 0)
      .join("\n");
  }

  if (!value || typeof value !== "object") {
    return "";
  }

  if (typeof value.text === "string") {
    return value.text;
  }

  if (typeof value.output_text === "string") {
    return value.output_text;
  }

  if (typeof value.input_text === "string") {
    return value.input_text;
  }

  if (typeof value.content === "string" || Array.isArray(value.content)) {
    return textFromOpenAiValue(value.content);
  }

  if (value.message) {
    return textFromOpenAiValue(value.message);
  }

  return "";
}

function actorTypeForOpenAiRole(role) {
  switch (role) {
    case "user":
      return "user";
    case "assistant":
      return "assistant";
    case "tool":
      return "tool";
    case "system":
    case "developer":
      return "system";
    default:
      return "adapter";
  }
}

function eventTimeForOpenAiRecord(record) {
  return normalizeTimestamp(
    record.created_at ??
      record.timestamp ??
      record.created ??
      record.request?.created_at ??
      record.response?.created_at ??
      record.response?.created,
  );
}

function openAiConversationId(record, rawLineHash, lineNumber) {
  return (
    firstString(record.conversation_id, record.thread_id, record.session_id) ??
    `openai-api-line-${lineNumber}-${rawLineHash.slice("sha256:".length, "sha256:".length + 12)}`
  );
}

function openAiTurnId(record, lineNumber) {
  return firstString(record.turn_id, record.request_id, record.response_id, record.id) ?? `line-${lineNumber}`;
}

function openAiMessagesFromRecord(record) {
  if (Array.isArray(record.messages)) {
    return record.messages.map((message) => ({
      role: typeof message?.role === "string" ? message.role : "adapter",
      text: textFromOpenAiValue(message?.content ?? message?.text),
      messageId: firstString(message?.id, message?.message_id),
    }));
  }

  const messages = [];
  const inputText = textFromOpenAiValue(record.input ?? record.prompt ?? record.request?.input);
  if (inputText.length > 0) {
    messages.push({
      role: "user",
      text: inputText,
      messageId: firstString(record.input_id, record.request_id),
    });
  }

  const outputText = textFromOpenAiValue(
    record.output_text ?? record.output ?? record.completion ?? record.response?.output_text ?? record.response?.output,
  );
  if (outputText.length > 0) {
    messages.push({
      role: "assistant",
      text: outputText,
      messageId: firstString(record.output_id, record.response_id, record.id),
    });
  }

  return messages;
}

function buildOpenAiEvent({ record, message, messageIndex, lineNumber, rawLineHash, sourceHash, sequence, eventTime }) {
  const role = typeof message.role === "string" && message.role.length > 0 ? message.role : "adapter";
  const eventHash = sha256Digest(`${lineNumber}:${sequence}:${rawLineHash}:${messageIndex}:${role}:${message.text}`);
  const turnId = openAiTurnId(record, lineNumber);

  return {
    schema_version: "0.1.0",
    event_id: `openai-api-${eventHash.slice(0, 24)}`,
    event_type: eventTypeRegistry.messageCreated,
    event_time: eventTime,
    source: {
      harness: "openai-api-app",
      harness_kind: "api_application_log",
      adapter_name: "od4a-openai-api-app-log",
      adapter_version: "0.1.0",
      capture_method: "manual_import",
    },
    conversation_id: openAiConversationId(record, rawLineHash, lineNumber),
    turn_id: `${turnId}-${messageIndex + 1}`,
    sequence,
    actor: {
      type: actorTypeForOpenAiRole(role),
      role,
    },
    consent: {
      status: "unknown",
      scope: ["local_preview"],
      receipt_id: "pending",
      policy_version: "od4a-consent-0.1.0",
    },
    risk: {
      severity: "none",
      labels: [],
      score: 0,
    },
    redactions: [],
    provenance: {
      raw_source_hash: rawLineHash,
      normalization_run_id: `openai-api-log-${sourceHash.slice("sha256:".length, "sha256:".length + 16)}`,
      trust_level: "user_supplied",
    },
    data: {
      kind: "message",
      role,
      message_id: message.messageId ?? `${turnId}-${messageIndex + 1}`,
      parts: [
        {
          type: "text",
          text: message.text,
        },
      ],
      content_release_level: "raw_local_review",
      source_line: lineNumber,
    },
  };
}

export async function importOpenAiApiLog(sourcePath, targetDir) {
  const inputPath = resolve(process.cwd(), sourcePath);
  const packageRoot = resolve(process.cwd(), targetDir);
  const destinationPath = resolve(packageRoot, "data", "jsonl", "events.jsonl");
  await assertCanonicalJsonlWritable(destinationPath);

  let contents;
  try {
    contents = await readFile(inputPath);
  } catch (error) {
    throw new CliExit(1, [`Unable to read OpenAI API app-side JSONL at ${inputPath}`, error.message]);
  }

  const sourceHash = sha256Hex(contents);
  const events = [];
  let recordCount = 0;

  for (const [index, line] of contents.toString("utf8").split(/\r?\n/).entries()) {
    if (line.trim().length === 0) {
      continue;
    }

    const lineNumber = index + 1;
    let record;
    try {
      record = JSON.parse(line);
    } catch (error) {
      throw new CliExit(1, [`Invalid JSON on line ${lineNumber} of ${inputPath}`, error.message]);
    }

    recordCount += 1;
    const rawLineHash = sha256Hex(Buffer.from(line, "utf8"));
    const eventTime = requireEventTime(eventTimeForOpenAiRecord(record), lineNumber, inputPath);
    const messages = openAiMessagesFromRecord(record).filter((message) => message.text.length > 0);

    if (messages.length === 0) {
      throw new CliExit(1, [`No importable OpenAI message text on line ${lineNumber} of ${inputPath}`]);
    }

    for (const [messageIndex, message] of messages.entries()) {
      events.push(
        buildOpenAiEvent({
          record,
          message,
          messageIndex,
          lineNumber,
          rawLineHash,
          sourceHash,
          sequence: events.length,
          eventTime,
        }),
      );
    }
  }

  if (recordCount === 0) {
    throw new CliExit(1, ["Input OpenAI API app-side JSONL is empty"]);
  }

  await mkdir(resolve(packageRoot, "data", "jsonl"), { recursive: true });
  await writeFile(destinationPath, `${events.map((event) => JSON.stringify(event)).join("\n")}\n`);

  console.log(`Imported ${recordCount} OpenAI app-side records as ${events.length} OD4A events to ${destinationPath}`);
}

// --- Coding-agent hook adapters (codex + claude-code) -----------------------
// A single implementation parameterized by a per-adapter descriptor. The two
// adapters differ only in fallback identifiers, source metadata, the fields
// consulted for tool name / command, and their user-facing message strings.

function hookName(record, fallback) {
  return (
    firstString(record.hook_event_name, record.hook_event, record.event_name, record.event, record.type) ?? fallback
  );
}

function hookConversationId(record, rawLineHash, lineNumber, linePrefix) {
  return (
    firstString(record.session_id, record.conversation_id, record.thread_id, record["thread-id"]) ??
    `${linePrefix}${lineNumber}-${rawLineHash.slice("sha256:".length, "sha256:".length + 12)}`
  );
}

function hookTurnId(record, lineNumber) {
  return (
    firstString(record.turn_id, record["turn-id"], record.request_id, record.tool_call_id, record.id) ??
    `line-${lineNumber}`
  );
}

// Harness notification payloads (documented `Notification` hook events)
// carry UI copy such as permission prompts, not donor speech. They still
// import at the raw local-review tier, but attributed to the system actor so
// they are never mistaken for a user message.
function isHarnessNotification(record, descriptor) {
  return hookName(record, descriptor.hookNameFallback) === "Notification" || isNonEmptyString(record.notification_type);
}

function hookMessageFromRecord(record, descriptor) {
  const role = isHarnessNotification(record, descriptor)
    ? "system"
    : (firstString(record.role) ?? (record.response || record.output ? "assistant" : "user"));
  const text = textFromOpenAiValue(record.prompt ?? record.input ?? record.message ?? record.response ?? record.output);

  if (text.length === 0) {
    return null;
  }

  return {
    actorType: actorTypeForOpenAiRole(role),
    role,
    eventType: eventTypeRegistry.messageCreated,
    data: {
      kind: "message",
      hook_event_name: hookName(record, descriptor.hookNameFallback),
      role,
      message_id: firstString(record.message_id, record.id),
      parts: [
        {
          type: "text",
          text,
        },
      ],
      content_release_level: "raw_local_review",
    },
  };
}

function hookToolFromRecord(record, descriptor) {
  const toolName = descriptor.toolName(record);
  const command = descriptor.command(record);

  if (!toolName && !command) {
    return null;
  }

  return {
    actorType: "tool",
    role: "tool",
    eventType: eventTypeRegistry.toolInvoked,
    data: {
      kind: "tool_event",
      hook_event_name: hookName(record, descriptor.hookNameFallback),
      tool_name: toolName ?? "unknown",
      ...(command ? { command } : {}),
      ...(isNonEmptyString(record.decision) ? { decision: record.decision } : {}),
      ...(Number.isInteger(record.exit_code) ? { exit_code: record.exit_code } : {}),
      content_release_level: "raw_local_review",
    },
  };
}

// Codex's real `notify` interface passes agent-turn-complete payloads with
// kebab-case fields: the turn's user input messages and the final assistant
// message (see codex-rs/hooks/src/legacy_notify.rs). Map them to one message
// event each. Only adapters that opt in via descriptor.turnCompleteMessages
// consult these fields.
function hookTurnCompleteMessagesFromRecord(record, descriptor) {
  if (!descriptor.turnCompleteMessages) {
    return [];
  }

  const messages = [];
  const inputMessages = Array.isArray(record["input-messages"]) ? record["input-messages"] : [];

  for (const inputMessage of inputMessages) {
    const text = textFromOpenAiValue(inputMessage);
    if (text.length > 0) {
      messages.push({ role: "user", text });
    }
  }

  const assistantText = textFromOpenAiValue(record["last-assistant-message"]);
  if (assistantText.length > 0) {
    messages.push({ role: "assistant", text: assistantText });
  }

  return messages.map(({ role, text }) => ({
    actorType: actorTypeForOpenAiRole(role),
    role,
    eventType: eventTypeRegistry.messageCreated,
    data: {
      kind: "message",
      hook_event_name: hookName(record, descriptor.hookNameFallback),
      role,
      message_id: firstString(record.message_id, record.id),
      parts: [
        {
          type: "text",
          text,
        },
      ],
      content_release_level: "raw_local_review",
    },
  }));
}

function hookImportablesFromRecord(record, descriptor) {
  const single = hookMessageFromRecord(record, descriptor) ?? hookToolFromRecord(record, descriptor);
  if (single) {
    return [single];
  }
  return hookTurnCompleteMessagesFromRecord(record, descriptor);
}

function buildHookEvent({ record, normalized, lineNumber, rawLineHash, sourceHash, sequence, eventTime, descriptor }) {
  const name = hookName(record, descriptor.hookNameFallback);
  const eventHash = sha256Digest(`${lineNumber}:${sequence}:${rawLineHash}:${name}:${JSON.stringify(normalized.data)}`);
  const turnId = hookTurnId(record, lineNumber);

  return {
    schema_version: "0.1.0",
    event_id: `${descriptor.eventIdPrefix}${eventHash.slice(0, 24)}`,
    event_type: normalized.eventType,
    event_time: eventTime,
    source: { ...descriptor.source },
    conversation_id: hookConversationId(record, rawLineHash, lineNumber, descriptor.conversationLinePrefix),
    turn_id: turnId,
    sequence,
    actor: {
      type: normalized.actorType,
      role: normalized.role,
    },
    consent: {
      status: "unknown",
      scope: ["local_preview"],
      receipt_id: "pending",
      policy_version: "od4a-consent-0.1.0",
    },
    risk: {
      severity: "none",
      labels: [],
      score: 0,
    },
    redactions: [],
    provenance: {
      raw_source_hash: rawLineHash,
      normalization_run_id: `${descriptor.normalizationRunPrefix}${sourceHash.slice("sha256:".length, "sha256:".length + 16)}`,
      trust_level: "user_supplied",
    },
    data: {
      ...normalized.data,
      source_line: lineNumber,
    },
  };
}

const codexHookDescriptor = {
  hookNameFallback: "codex_hook",
  conversationLinePrefix: "codex-hook-line-",
  eventIdPrefix: "codex-hook-",
  normalizationRunPrefix: "codex-hook-",
  source: {
    harness: "codex",
    harness_kind: "coding_agent",
    adapter_name: "od4a-codex-hook",
    adapter_version: "0.1.0",
    capture_method: "documented_hook",
  },
  toolName: (record) => firstString(record.tool_name, record.tool, record.name, record.command?.name),
  command: (record) =>
    typeof record.command === "string" ? record.command : firstString(record.command?.text, record.command_text),
  turnCompleteMessages: true,
  readError: (inputPath) => `Unable to read Codex hook JSONL at ${inputPath}`,
  noImportable: (lineNumber, inputPath) =>
    `No importable Codex hook message or tool event on line ${lineNumber} of ${inputPath}`,
  empty: "Input Codex hook JSONL is empty",
  success: (recordCount, eventCount, destinationPath) =>
    `Imported ${recordCount} Codex hook records as ${eventCount} OD4A events to ${destinationPath}`,
};

const claudeCodeHookDescriptor = {
  hookNameFallback: "claude_code_hook",
  conversationLinePrefix: "claude-code-hook-line-",
  eventIdPrefix: "claude-code-hook-",
  normalizationRunPrefix: "claude-code-hook-",
  source: {
    harness: "claude-code",
    harness_kind: "coding_agent",
    adapter_name: "od4a-claude-code-hook",
    adapter_version: "0.1.0",
    capture_method: "documented_hook",
  },
  toolName: (record) => firstString(record.tool_name, record.tool, record.name, record.tool_input?.name),
  command: (record) =>
    typeof record.command === "string"
      ? record.command
      : firstString(record.command?.text, record.command_text, record.tool_input?.command),
  readError: (inputPath) => `Unable to read Claude Code hook JSONL at ${inputPath}`,
  noImportable: (lineNumber, inputPath) =>
    `No importable Claude Code hook message or tool event on line ${lineNumber} of ${inputPath}`,
  empty: "Input Claude Code hook JSONL is empty",
  success: (recordCount, eventCount, destinationPath) =>
    `Imported ${recordCount} Claude Code hook records as ${eventCount} OD4A events to ${destinationPath}`,
};

async function importHookLog(sourcePath, targetDir, descriptor) {
  const inputPath = resolve(process.cwd(), sourcePath);
  const packageRoot = resolve(process.cwd(), targetDir);
  const destinationPath = resolve(packageRoot, "data", "jsonl", "events.jsonl");

  await assertCanonicalJsonlWritable(destinationPath);

  let contents;
  try {
    contents = await readFile(inputPath);
  } catch (error) {
    throw new CliExit(1, [descriptor.readError(inputPath), error.message]);
  }

  const sourceHash = sha256Hex(contents);
  const events = [];
  let recordCount = 0;

  for (const [index, line] of contents.toString("utf8").split(/\r?\n/).entries()) {
    if (line.trim().length === 0) {
      continue;
    }

    const lineNumber = index + 1;
    let record;
    try {
      record = JSON.parse(line);
    } catch (error) {
      throw new CliExit(1, [`Invalid JSON on line ${lineNumber} of ${inputPath}`, error.message]);
    }

    recordCount += 1;
    const rawLineHash = sha256Hex(Buffer.from(line, "utf8"));
    const eventTime = requireEventTime(hookEventTime(record), lineNumber, inputPath);
    const normalizedRecords = hookImportablesFromRecord(record, descriptor);

    if (normalizedRecords.length === 0) {
      throw new CliExit(1, [descriptor.noImportable(lineNumber, inputPath)]);
    }

    for (const normalized of normalizedRecords) {
      events.push(
        buildHookEvent({
          record,
          normalized,
          lineNumber,
          rawLineHash,
          sourceHash,
          sequence: events.length,
          eventTime,
          descriptor,
        }),
      );
    }
  }

  if (recordCount === 0) {
    throw new CliExit(1, [descriptor.empty]);
  }

  await mkdir(resolve(packageRoot, "data", "jsonl"), { recursive: true });
  await writeFile(destinationPath, `${events.map((event) => JSON.stringify(event)).join("\n")}\n`);

  console.log(descriptor.success(recordCount, events.length, destinationPath));
}

export function importCodexHookLog(sourcePath, targetDir) {
  return importHookLog(sourcePath, targetDir, codexHookDescriptor);
}

export function importClaudeCodeHookLog(sourcePath, targetDir) {
  return importHookLog(sourcePath, targetDir, claudeCodeHookDescriptor);
}
