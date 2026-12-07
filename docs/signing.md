# Package Signing

OD4A packages are signed with ed25519 (via `node:crypto`, zero-dependency).
A signature binds the exact bytes of the release manifest **and** of every
consent receipt and redaction report the manifest lists. The public publish
gates (`hf-sample`, `publish-hf`) refuse unsigned or stale-signed packages.

## Commands

```bash
od4a keygen ~/keys/od4a-signing-key.pem
od4a sign my-package --key ~/keys/od4a-signing-key.pem
od4a verify-signature my-package
od4a verify-signature my-package --key ~/keys/od4a-signing-key.pem.pub
```

- `keygen` writes a PEM PKCS#8 private key (mode 600) and a `<path>.pub`
  SPKI public key. It refuses to overwrite existing key files and refuses to
  write keys inside a package directory, because anything inside a package
  can be exported or published with the data.
- `sign` reads `metadata/manifest.json`, hashes it and every listed consent
  receipt and redaction report, and writes `signatures/manifest.sig.json`.
  Re-running `sign` after any manifest, receipt, or report change is the
  normal re-sign flow and overwrites the previous signature. It refuses
  private keys stored inside the package being signed.
- `verify-signature` re-checks everything the gates check and prints the
  signer fingerprint, signing time, and affirmation counts. `--key` pins an
  expected public key; without it, verification proves integrity and
  affirmation by the embedded key, not signer identity.

## Signature file format

`signatures/manifest.sig.json`
(schema: `schemas/package-signature.schema.json`):

```json
{
  "schema_version": "0.1.0",
  "algorithm": "ed25519",
  "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
  "payload": {
    "kind": "od4a-package-signature",
    "package_id": "od4a-example-minimal",
    "manifest_path": "metadata/manifest.json",
    "manifest_sha256": "sha256:...",
    "consent_receipts": [{ "path": "receipts/consent-001.json", "sha256": "sha256:..." }],
    "redaction_reports": [{ "path": "reports/redaction-report.json", "sha256": "sha256:..." }],
    "signed_at": "2026-07-06T12:00:00.000Z",
    "consent_affirmation": "The signer affirms that the listed consent receipts were accurate and in force for this package when it was signed."
  },
  "signature": "base64(ed25519 signature over the UTF-8 JSON serialization of payload)"
}
```

The signed bytes are `JSON.stringify(payload)` exactly as stored; verifiers
re-serialize the parsed `payload` object, which round-trips byte-identically
because JSON object key order is preserved.

## Why receipt and report hashes are signed

Consent receipts bind to the manifest hash, but the manifest only lists
receipt *paths*. Without signed content hashes, a receipt could be edited
after signing — scope widened, purposes changed — without invalidating
anything. Signing the receipt bytes makes the signature usable as
consent-affirmation evidence: it proves exactly which receipt contents the
signer saw and affirmed at signing time. Any post-signing edit to the
manifest, a receipt, or a report fails the gates with a specific
`package_signature_*` issue until the package is deliberately re-signed.

## Gate behavior (fail-closed)

`hf-sample` and `publish-hf` require at least one signature file under
`signatures/`, and every file there (except `.gitkeep`) must be a valid
signature over the current manifest, receipt, and report bytes. Missing,
malformed, cryptographically invalid, or stale signatures — and unexpected
entries such as symlinks — each block with a distinct issue code.

## Trust model and limits

- A signature proves **integrity** (nothing in the signed set changed since
  signing) and **affirmation** (the keyholder saw and endorsed this exact
  release evidence). It does not prove **identity**: any keypair can sign.
  When identity matters, pin the signer out-of-band: `verify-signature
  --key <pub.pem>` pins one exact public key, and `verify-signature
  --trusted-keys <file>` pins a list of allowed signer fingerprints (one
  `sha256:<64 hex>` per line, `#` comments allowed). Obtain fingerprints
  over a channel you already trust — they are printed by `keygen`, `sign`,
  and `verify-signature`. A hosted key registry is future work and is
  required before any hosted distribution of donated packages.
- The signature does not make content safe. Redaction, risk scanning, and
  consent gates run independently; signing is the last step, not a shortcut.
- Private keys never belong in a package or repository. The repository
  secret scan flags PEM private key blocks; the checked-in example
  signatures were produced with an ephemeral key that was discarded after
  signing (their public keys remain embedded in the signature files, which
  is sufficient for verification).

## Maintaining the example fixtures

The `public_release` example packages carry checked-in signatures that
`npm run validate` verifies. After editing an example manifest, receipt, or
report, re-sign with a fresh ephemeral key:

```bash
od4a keygen /tmp/od4a-example-key.pem
od4a sign examples/minimal-package --key /tmp/od4a-example-key.pem
od4a sign examples/public-safe-conversation-package --key /tmp/od4a-example-key.pem
rm /tmp/od4a-example-key.pem /tmp/od4a-example-key.pem.pub
```
