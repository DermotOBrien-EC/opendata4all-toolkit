import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { isAbsolute, relative, resolve } from "node:path";

// Error type used across lib/ to signal a controlled CLI exit. Deep logic no
// longer calls process.exit(); it throws CliExit and bin/od4a.mjs maps it to
// the same stderr messages and exit code the original code produced.
export class CliExit extends Error {
  constructor(exitCode, messages = []) {
    super(Array.isArray(messages) ? messages.join("\n") : String(messages));
    this.name = "CliExit";
    this.exitCode = exitCode;
    this.messages = Array.isArray(messages) ? messages : [messages];
  }
}

export function sha256Hex(contents) {
  return `sha256:${createHash("sha256").update(contents).digest("hex")}`;
}

export function sha256Digest(contents) {
  return createHash("sha256").update(contents).digest("hex");
}

export function jsonlLines(contents) {
  return contents
    .toString("utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0);
}

export function isObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}

export function hasNonEmptyArray(value) {
  return Array.isArray(value) && value.length > 0;
}

export function isNonBlankString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

export function hasOnlyNonBlankStrings(value) {
  return Array.isArray(value) && value.every(isNonBlankString);
}

export function firstString(...values) {
  for (const value of values) {
    if (typeof value === "string" && value.trim().length > 0) {
      return value;
    }
  }
  return null;
}

// Canonical timestamp form: uppercase T/Z, explicit timezone, real calendar
// components. Deliberately stricter than JSON Schema "format: date-time"
// (which also allows lowercase t/z): everything od4a emits is
// Date#toISOString() output, and V8's Date.parse alone accepts impossible
// dates like 2026-02-30 by rolling them into the next month.
const strictIsoTimestampPattern =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?(?:Z|[+-]([0-9]{2}):([0-9]{2}))$/;

export function isStrictIsoTimestamp(value) {
  if (typeof value !== "string" || value.length > 40) {
    return false;
  }

  const match = strictIsoTimestampPattern.exec(value);
  if (!match) {
    return false;
  }

  const [, year, month, day, hour, minute, second, offsetHour, offsetMinute] = match.map(Number);
  if (month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59) {
    return false;
  }
  if (match[7] !== undefined && (offsetHour > 23 || offsetMinute > 59)) {
    return false;
  }

  return day <= new Date(Date.UTC(year, month, 0)).getUTCDate();
}

// Epoch bounds for numeric timestamps: 2000-01-01T00:00:00Z .. 2100-01-01T00:00:00Z.
const minEpochSeconds = 946_684_800;
const maxEpochSeconds = 4_102_444_800;

export function normalizeTimestamp(value) {
  if (typeof value === "string") {
    return isStrictIsoTimestamp(value) ? new Date(value).toISOString() : null;
  }

  if (typeof value === "number" && Number.isFinite(value)) {
    // Seconds-vs-milliseconds inference is only safe where the two readings
    // cannot both be plausible: accept epoch values inside 2000-2100 in
    // exactly one unit and fail closed on everything else instead of
    // recording a wrong-but-valid instant.
    if (value >= minEpochSeconds && value < maxEpochSeconds) {
      return new Date(value * 1000).toISOString();
    }
    if (value >= minEpochSeconds * 1000 && value < maxEpochSeconds * 1000) {
      return new Date(value).toISOString();
    }
  }

  return null;
}

export function resolvePackageFile(packageRoot, relativePath, description) {
  if (!isNonEmptyString(relativePath) || isAbsolute(relativePath) || relativePath.includes("\0")) {
    throw new Error(`${description}_path_invalid`);
  }

  const resolvedPath = resolve(packageRoot, relativePath);
  const relativePathFromRoot = relative(packageRoot, resolvedPath);
  if (
    relativePathFromRoot.length === 0 ||
    relativePathFromRoot.startsWith("..") ||
    isAbsolute(relativePathFromRoot)
  ) {
    throw new Error(`${description}_path_outside_package`);
  }

  return resolvedPath;
}

export function isSameOrNestedPath(parentPath, childPath) {
  const relativePath = relative(parentPath, childPath);
  return relativePath === "" || (!relativePath.startsWith("..") && !isAbsolute(relativePath));
}

export async function readJsonFile(jsonPath, description) {
  let contents;
  try {
    contents = await readFile(jsonPath, "utf8");
  } catch (error) {
    throw new CliExit(1, [`Unable to read ${description} at ${jsonPath}`, error.message]);
  }

  try {
    return JSON.parse(contents);
  } catch (error) {
    throw new CliExit(1, [`Invalid JSON in ${description} at ${jsonPath}`, error.message]);
  }
}

export async function readPackageJsonFile(packageRoot, relativePath, description) {
  const filePath = resolvePackageFile(packageRoot, relativePath, description);

  let contents;
  try {
    contents = await readFile(filePath, "utf8");
  } catch {
    throw new Error(`${description}_read_failed:${relativePath}`);
  }

  try {
    return JSON.parse(contents);
  } catch {
    throw new Error(`${description}_json_invalid:${relativePath}`);
  }
}

export function markdownCell(value) {
  return String(value ?? "")
    .replace(/\r?\n/g, " ")
    .replace(/\|/g, "\\|")
    .trim();
}

export function markdownList(values, fallback = "None recorded.") {
  if (!Array.isArray(values) || values.length === 0) {
    return `- ${fallback}`;
  }

  return values.map((value) => `- ${markdownCell(value)}`).join("\n");
}
