import { access, mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as signBytes, verify as verifyBytes } from "node:crypto";
import { dirname, resolve } from "node:path";

import {
  CliExit,
  isNonEmptyString,
  isObject,
  isSameOrNestedPath,
  isStrictIsoTimestamp,
  readPackageJsonFile,
  resolvePackageFile,
  sha256Hex,
} from "./util.mjs";
import { readPackageManifest } from "./package.mjs";

const SIGN_USAGE = "Usage: od4a sign [package-dir] --key <private-key-path>";
const VERIFY_SIGNATURE_USAGE =
  "Usage: od4a verify-signature [package-dir] [--key <public-key-path>] [--trusted-keys <fingerprint-file>]";

export const packageSignatureKind = "od4a-package-signature";
export const packageSignatureRelativePath = "signatures/manifest.sig.json";

// The signature covers the manifest bytes plus the exact bytes of every
// consent receipt and redaction report the manifest lists. Receipts bind to
// the manifest hash but the manifest only lists receipt paths, so without
// the receipt hashes a receipt could be edited after signing without
// invalidating anything. Including them makes the signature usable as
// consent-affirmation evidence: it proves which receipt contents the signer
// saw.
const consentAffirmation =
  "The signer affirms that the listed consent receipts were accurate and in force for this package when it was signed.";

function signedPayloadBytes(payload) {
  return Buffer.from(JSON.stringify(payload), "utf8");
}

function publicKeyFingerprint(publicKey) {
  return sha256Hex(publicKey.export({ type: "spki", format: "der" }));
}

async function isPackageDirectory(directoryPath) {
  for (const marker of [resolve(directoryPath, "metadata", "manifest.json"), resolve(directoryPath, "data", "jsonl")]) {
    try {
      await access(marker);
      return true;
    } catch {
      // marker absent; keep checking
    }
  }
  return false;
}

async function insidePackageDirectory(filePath) {
  let current = dirname(filePath);
  while (true) {
    if (await isPackageDirectory(current)) {
      return current;
    }
    const parent = dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
}

async function refuseExistingFile(filePath) {
  try {
    await access(filePath);
  } catch {
    return;
  }
  throw new CliExit(1, [`Refusing to overwrite existing key file: ${filePath}`]);
}

export async function keygenCommand(keyPath) {
  if (!isNonEmptyString(keyPath)) {
    throw new CliExit(1, ["Usage: od4a keygen <private-key-path>"]);
  }

  const privateKeyPath = resolve(process.cwd(), keyPath);
  const publicKeyPath = `${privateKeyPath}.pub`;

  await refuseExistingFile(privateKeyPath);
  await refuseExistingFile(publicKeyPath);

  // A private key stored inside a package can be copied, published, or
  // committed alongside the data it signs; refuse rather than warn.
  const containingPackage = await insidePackageDirectory(privateKeyPath);
  if (containingPackage) {
    throw new CliExit(1, [
      `Refusing to write a private signing key inside a package directory: ${containingPackage}`,
      "Store signing keys outside any package so they cannot be exported or published with the data.",
    ]);
  }

  const { privateKey, publicKey } = generateKeyPairSync("ed25519");

  await mkdir(dirname(privateKeyPath), { recursive: true });
  await writeFile(privateKeyPath, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  await writeFile(publicKeyPath, publicKey.export({ type: "spki", format: "pem" }));

  console.log(`Wrote ed25519 private signing key to ${privateKeyPath}`);
  console.log(`Wrote public verification key to ${publicKeyPath}`);
  console.log(`Public key fingerprint: ${publicKeyFingerprint(publicKey)}`);
  console.log("Keep the private key outside every package directory and never commit it.");
}

function parseKeyOptions(values, usage, allowedFlags) {
  const options = { packageDir: ".", keyPath: undefined, trustedKeysPath: undefined };
  const optionKeys = { "--key": "keyPath", "--trusted-keys": "trustedKeysPath" };

  let index = 0;
  if (values[index] && !values[index].startsWith("--")) {
    options.packageDir = values[index];
    index += 1;
  }

  while (index < values.length) {
    const value = values[index];
    if (allowedFlags.includes(value)) {
      if (index + 1 >= values.length || values[index + 1].startsWith("--")) {
        throw new CliExit(1, [`${value} requires a value`, usage]);
      }
      options[optionKeys[value]] = values[index + 1];
      index += 2;
    } else {
      throw new CliExit(1, [`Unknown option: ${value}`, usage]);
    }
  }

  return options;
}

// Trusted-keys files pin which signers a verifier accepts: one
// sha256:<64 hex> public-key fingerprint per line (the fingerprint keygen,
// sign, and verify-signature print), with # comments and blank lines
// allowed. Fail closed on malformed lines and on files that pin nothing.
function parseTrustedKeyFingerprints(contents, trustedKeysPath) {
  const fingerprints = new Set();

  for (const [index, line] of contents.split(/\r?\n/).entries()) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }
    if (!/^sha256:[0-9a-f]{64}$/.test(trimmed)) {
      throw new CliExit(1, [
        `Invalid trusted-keys entry on line ${index + 1} of ${trustedKeysPath}: expected sha256:<64 hex>`,
      ]);
    }
    fingerprints.add(trimmed);
  }

  if (fingerprints.size === 0) {
    throw new CliExit(1, [`No trusted key fingerprints found in ${trustedKeysPath}`]);
  }

  return fingerprints;
}

async function hashedPackageFiles(packageRoot, relativePaths, description) {
  const entries = [];
  for (const relativePath of Array.isArray(relativePaths) ? relativePaths : []) {
    const filePath = resolvePackageFile(packageRoot, relativePath, description);
    let contents;
    try {
      contents = await readFile(filePath);
    } catch (error) {
      throw new CliExit(1, [`Unable to read ${description.replace(/_/g, " ")} at ${filePath}`, error.message]);
    }
    entries.push({ path: relativePath, sha256: sha256Hex(contents) });
  }
  return entries;
}

export async function signPackageCommand(rawArgs) {
  const options = parseKeyOptions(rawArgs, SIGN_USAGE, ["--key"]);
  if (!isNonEmptyString(options.keyPath)) {
    throw new CliExit(1, ["sign requires --key <private-key-path>", SIGN_USAGE]);
  }

  const packageRoot = resolve(process.cwd(), options.packageDir);
  const privateKeyPath = resolve(process.cwd(), options.keyPath);

  if (isSameOrNestedPath(packageRoot, privateKeyPath)) {
    throw new CliExit(1, [
      `Refusing to sign with a private key stored inside the package: ${privateKeyPath}`,
      "Store signing keys outside every package so they cannot be exported or published with the data.",
    ]);
  }

  let privateKeyPem;
  try {
    privateKeyPem = await readFile(privateKeyPath, "utf8");
  } catch (error) {
    throw new CliExit(1, [`Unable to read private key at ${privateKeyPath}`, error.message]);
  }

  let privateKey;
  try {
    privateKey = createPrivateKey(privateKeyPem);
  } catch (error) {
    throw new CliExit(1, [`Invalid private key at ${privateKeyPath}`, error.message]);
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new CliExit(1, [`Signing requires an ed25519 key; got ${privateKey.asymmetricKeyType} at ${privateKeyPath}`]);
  }

  const { manifest, manifestHash } = await readPackageManifest(options.packageDir);
  const consentReceipts = await hashedPackageFiles(packageRoot, manifest.consent_receipts, "consent_receipt");
  const redactionReports = await hashedPackageFiles(packageRoot, manifest.redaction_reports, "redaction_report");

  const payload = {
    kind: packageSignatureKind,
    package_id: isNonEmptyString(manifest.package_id) ? manifest.package_id : "unknown",
    manifest_path: "metadata/manifest.json",
    manifest_sha256: manifestHash,
    consent_receipts: consentReceipts,
    redaction_reports: redactionReports,
    signed_at: new Date().toISOString(),
    consent_affirmation: consentAffirmation,
  };

  const publicKey = createPublicKey(privateKey);
  const signatureFile = {
    schema_version: "0.1.0",
    algorithm: "ed25519",
    public_key: publicKey.export({ type: "spki", format: "pem" }),
    payload,
    signature: signBytes(null, signedPayloadBytes(payload), privateKey).toString("base64"),
  };

  const signaturePath = resolve(packageRoot, "signatures", "manifest.sig.json");
  await mkdir(dirname(signaturePath), { recursive: true });
  await writeFile(signaturePath, `${JSON.stringify(signatureFile, null, 2)}\n`);

  console.log(`Wrote package signature to ${signaturePath}`);
  console.log(`Manifest hash: ${manifestHash}`);
  console.log(`Public key fingerprint: ${publicKeyFingerprint(publicKey)}`);
  console.log(`Consent receipts affirmed: ${consentReceipts.length}`);
  console.log(`Redaction reports affirmed: ${redactionReports.length}`);
}

function hashedEntriesIssues(entries, listedPaths, signaturePath, kindLabel, issues) {
  const expectedPaths = Array.isArray(listedPaths) ? [...listedPaths].sort() : [];

  if (!Array.isArray(entries) || entries.some((entry) => !isObject(entry) || !isNonEmptyString(entry.path) || !isNonEmptyString(entry.sha256))) {
    issues.push(`package_signature_malformed:${signaturePath}`);
    return [];
  }

  const signedPaths = entries.map((entry) => entry.path).sort();
  if (JSON.stringify(signedPaths) !== JSON.stringify(expectedPaths)) {
    issues.push(`package_signature_${kindLabel}_set_mismatch:${signaturePath}`);
  }

  return entries;
}

async function signatureFileIssues(packageRoot, manifest, manifestHash, signaturePath, expectedPublicKeyPem, trustedKeyFingerprints) {
  const issues = [];

  let signatureFile;
  try {
    signatureFile = await readPackageJsonFile(packageRoot, signaturePath, "package_signature");
  } catch (error) {
    return [error.message];
  }

  if (
    !isObject(signatureFile) ||
    signatureFile.schema_version !== "0.1.0" ||
    signatureFile.algorithm !== "ed25519" ||
    !isNonEmptyString(signatureFile.public_key) ||
    !isNonEmptyString(signatureFile.signature) ||
    !isObject(signatureFile.payload)
  ) {
    return [`package_signature_malformed:${signaturePath}`];
  }

  const payload = signatureFile.payload;
  if (payload.kind !== packageSignatureKind || !isStrictIsoTimestamp(payload.signed_at)) {
    issues.push(`package_signature_malformed:${signaturePath}`);
  }

  let publicKey;
  try {
    publicKey = createPublicKey(signatureFile.public_key);
  } catch {
    issues.push(`package_signature_public_key_invalid:${signaturePath}`);
    return issues;
  }
  if (publicKey.asymmetricKeyType !== "ed25519") {
    issues.push(`package_signature_public_key_invalid:${signaturePath}`);
    return issues;
  }

  if (expectedPublicKeyPem) {
    let expectedPublicKey;
    try {
      expectedPublicKey = createPublicKey(expectedPublicKeyPem);
    } catch (error) {
      throw new CliExit(1, ["Invalid expected public key", error.message]);
    }
    const matches = publicKey
      .export({ type: "spki", format: "der" })
      .equals(expectedPublicKey.export({ type: "spki", format: "der" }));
    if (!matches) {
      issues.push(`package_signature_key_mismatch:${signaturePath}`);
    }
  }

  if (trustedKeyFingerprints && !trustedKeyFingerprints.has(publicKeyFingerprint(publicKey))) {
    issues.push(`package_signature_key_not_trusted:${signaturePath}`);
  }

  let signatureValid = false;
  try {
    signatureValid = verifyBytes(
      null,
      signedPayloadBytes(payload),
      publicKey,
      Buffer.from(signatureFile.signature, "base64"),
    );
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    issues.push(`package_signature_invalid:${signaturePath}`);
  }

  if (payload.manifest_sha256 !== manifestHash) {
    issues.push(`package_signature_manifest_hash_mismatch:${signaturePath}`);
  }

  const receiptEntries = hashedEntriesIssues(payload.consent_receipts, manifest.consent_receipts, signaturePath, "receipt", issues);
  const reportEntries = hashedEntriesIssues(payload.redaction_reports, manifest.redaction_reports, signaturePath, "report", issues);

  for (const [entries, kindLabel, description] of [
    [receiptEntries, "receipt", "consent_receipt"],
    [reportEntries, "report", "redaction_report"],
  ]) {
    for (const entry of entries) {
      let contents;
      try {
        contents = await readFile(resolvePackageFile(packageRoot, entry.path, description));
      } catch {
        issues.push(`${description}_read_failed:${entry.path}`);
        continue;
      }
      if (sha256Hex(contents) !== entry.sha256) {
        issues.push(`package_signature_${kindLabel}_hash_mismatch:${entry.path}`);
      }
    }
  }

  return issues;
}

// Fail-closed signature sweep used by the hf-sample/publish-hf gates and by
// `od4a verify-signature`: at least one signature file must exist under
// signatures/, and every file there (except .gitkeep) must be a valid
// signature over the current manifest, receipt, and report bytes.
export async function packageSignatureIssues(packageRoot, manifest, manifestHash, { expectedPublicKeyPem, trustedKeyFingerprints } = {}) {
  const issues = [];
  const signatureFiles = [];

  let entries = [];
  try {
    entries = await readdir(resolve(packageRoot, "signatures"), { withFileTypes: true });
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }

  for (const entry of entries) {
    if (entry.isFile()) {
      if (entry.name === ".gitkeep") {
        continue;
      }
      signatureFiles.push(`signatures/${entry.name}`);
    } else {
      issues.push(`package_signature_unexpected_entry:signatures/${entry.name}`);
    }
  }

  if (signatureFiles.length === 0) {
    issues.push("package_signature_required");
    return [...new Set(issues)];
  }

  for (const signaturePath of signatureFiles.sort()) {
    issues.push(
      ...(await signatureFileIssues(
        packageRoot,
        manifest,
        manifestHash,
        signaturePath,
        expectedPublicKeyPem,
        trustedKeyFingerprints,
      )),
    );
  }

  return [...new Set(issues)];
}

export async function listPackageSignatureFiles(packageRoot) {
  let entries = [];
  try {
    entries = await readdir(resolve(packageRoot, "signatures"), { withFileTypes: true });
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }

  return entries
    .filter((entry) => entry.isFile() && entry.name !== ".gitkeep")
    .map((entry) => `signatures/${entry.name}`)
    .sort();
}

export async function verifySignatureCommand(rawArgs) {
  const options = parseKeyOptions(rawArgs, VERIFY_SIGNATURE_USAGE, ["--key", "--trusted-keys"]);
  const packageRoot = resolve(process.cwd(), options.packageDir);
  const { manifest, manifestHash } = await readPackageManifest(options.packageDir);

  let expectedPublicKeyPem;
  if (options.keyPath) {
    const publicKeyPath = resolve(process.cwd(), options.keyPath);
    try {
      expectedPublicKeyPem = await readFile(publicKeyPath, "utf8");
    } catch (error) {
      throw new CliExit(1, [`Unable to read public key at ${publicKeyPath}`, error.message]);
    }
  }

  let trustedKeyFingerprints;
  if (options.trustedKeysPath) {
    const trustedKeysPath = resolve(process.cwd(), options.trustedKeysPath);
    let trustedKeysContents;
    try {
      trustedKeysContents = await readFile(trustedKeysPath, "utf8");
    } catch (error) {
      throw new CliExit(1, [`Unable to read trusted keys at ${trustedKeysPath}`, error.message]);
    }
    trustedKeyFingerprints = parseTrustedKeyFingerprints(trustedKeysContents, trustedKeysPath);
  }

  const issues = await packageSignatureIssues(packageRoot, manifest, manifestHash, {
    expectedPublicKeyPem,
    trustedKeyFingerprints,
  });

  console.log(`Signature verification: ${issues.length === 0 ? "passed" : "failed"}`);
  console.log(`Issues: ${issues.length}`);
  for (const issue of issues) {
    console.log(`- ${issue}`);
  }

  if (issues.length > 0) {
    throw new CliExit(1);
  }

  for (const signaturePath of await listPackageSignatureFiles(packageRoot)) {
    const signatureFile = await readPackageJsonFile(packageRoot, signaturePath, "package_signature");
    console.log(`Signature: ${signaturePath}`);
    console.log(`Signed at: ${signatureFile.payload.signed_at}`);
    console.log(`Public key fingerprint: ${publicKeyFingerprint(createPublicKey(signatureFile.public_key))}`);
    console.log(`Consent receipts affirmed: ${signatureFile.payload.consent_receipts.length}`);
    console.log(`Redaction reports affirmed: ${signatureFile.payload.redaction_reports.length}`);
  }
}
