// Event schema vocabulary: the canonical event type registry plus the allowed
// enumeration values for public-safe verification. Kept dependency-free so it
// stays a leaf module. (riskLabelValues lives in lib/redact.mjs because it is
// derived from riskDetectors in lib/scan.mjs.)

export const eventTypeRegistry = Object.freeze({
  messageCreated: "org.opendata4all.message.created",
  toolInvoked: "org.opendata4all.tool.invoked",
});

export const eventTypeValues = new Set(Object.values(eventTypeRegistry));

export const sourceHarnessValues = new Set(["openai-api-app", "codex", "claude-code", "manual_fixture"]);

export const sourceAdapterNameValues = new Set([
  "od4a-openai-api-app-log",
  "od4a-codex-hook",
  "od4a-claude-code-hook",
  "od4a-manual-jsonl",
  "od4a-manual-jsonl-example",
  "od4a-public-safe-conversation-example",
  "od4a-controlled-research-example",
  "od4a-reproducibility-snapshot-example",
  "od4a-cli-redact-test",
]);

export const captureMethodValues = new Set([
  "native_api",
  "documented_hook",
  "structured_cli",
  "user_export",
  "manual_import",
  "mcp_proxy",
  "other_documented",
]);

export const actorTypeValues = new Set(["user", "assistant", "tool", "system", "reviewer", "adapter"]);
export const actorRoleValues = new Set(["user", "assistant", "tool", "system", "developer", "reviewer", "adapter"]);
export const consentStatusValues = new Set(["granted", "withheld", "revoked", "not_required", "unknown"]);
export const consentScopeValues = new Set([
  "local_preview",
  "local_review",
  "public_release",
  "controlled_research",
  "reproducibility_snapshot",
  "synthetic_fixture",
]);
export const riskSeverityValues = new Set(["none", "low", "medium", "high", "blocked"]);
export const trustLevelValues = new Set(["native", "documented", "user_supplied", "derived", "unknown"]);
export const redactionActionValues = new Set([
  "remove",
  "mask",
  "generalize",
  "replace_surrogate",
  "suppress_record",
  "withhold",
  "hmac_internal",
]);
export const partTypeValues = new Set(["text", "tool_call", "tool_result", "image", "audio", "file", "json", "other"]);
export const safeToolNameValues = new Set([
  "apply_patch",
  "bash",
  "git",
  "node",
  "npm",
  "python",
  "python3",
  "shell",
]);
