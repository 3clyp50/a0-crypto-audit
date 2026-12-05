---
name: crypto-audit
description: "Audit a folder, file or Git repository for cryptographic vulnerabilities, triage the findings, propose fixes and inventory quantum-vulnerable crypto."
triggers:
  - crypto audit
  - cryptography audit
  - audit cryptography
  - cryptographic vulnerabilities
  - weak crypto
  - insecure encryption
  - crypto security review
  - post-quantum readiness
  - quantum vulnerable crypto
  - TLS verification disabled
---

# Crypto Audit

Scan a codebase with `scripts/crypto_audit.py`, confirm each match in context, then report the real weaknesses with concrete fixes. Include the script in a `code_execution_tool` Python call and call `audit`; Agent Zero expands the include before the code runs, so never retype the script.

~~~json
{
  "tool_name": "code_execution_tool",
  "tool_args": {
    "runtime": "python",
    "code": "§§include(/a0/usr/plugins/crypto_audit/skills/crypto-audit/scripts/crypto_audit.py)\n\naudit(\"https://github.com/owner/repo\")"
  }
}
~~~

- `audit(target, ref=None, min_severity="info", limit=20)`:
  - `target` is a folder, a single file or a Git URL (`https://`, `ssh://`, `git://` or `user@host:path`). A URL is shallow-cloned into a new temporary folder; the report names that folder and the commit.
  - `ref` is a branch or tag of the URL. `min_severity` is `critical`, `high`, `medium`, `low` or `info`. `limit` caps the locations listed per rule.
- The report masks secret values and private-key bodies, so it is safe to print. Run it yourself in this chat rather than delegating the scan.
- For a folder on the user's computer, add `"destination": "host"` (A0 CLI or A0 Launcher connected). Paths in the report are then host paths.
- Private repositories need the destination's own Git credentials. If the clone asks for them, tell the user and audit a folder they cloned instead. Never ask for tokens in chat.
- Large repositories can take a while. If the call returns before the report, poll with `runtime: output` on the same session.

## Triage

The scanner matches patterns; it does not prove a vulnerability. Before reporting a finding, open the surrounding code and decide:

- **Confirmed**: the weak primitive protects something an attacker can reach (passwords, tokens, sessions, stored secrets, signatures, transport).
- **Context needed**: the impact depends on data or deployment you cannot see. Say what would confirm it.
- **False positive**: a non-security checksum (cache key, ETag, deduplication), a test fixture, documentation, or a protocol that mandates the algorithm (e.g. SHA-1 in Git object IDs). Drop it and mention the class briefly.

Findings marked `[test]` sit in tests, fixtures or examples: report them only when they leak real keys or ship to production. Work from critical to info and stop listing a rule's repeats once its pattern is clear.

## Report

1. One-paragraph verdict, then a table: severity, location (`path:line`), issue, why it matters here.
2. For each confirmed finding, a fix in the project's own language and libraries, as a minimal unified diff, plus the migration it needs: re-encrypt data, rotate keys, rehash passwords on next login, or keep reading the old format while writing the new one.
3. A committed private key or secret: rotate it first. Deleting it from the latest commit does not remove it from Git history.
4. A short post-quantum section from the `quantum-vulnerable` inventory: where RSA, ECC and DH are used and the migration path (hybrid ML-KEM key exchange, ML-DSA signatures, configurable algorithms). Present it as planning, not as a present vulnerability.
5. Limits: the scan covers source patterns only, not dependency CVEs, binaries or multi-line constructs. Suggest `pip-audit`, `npm audit` or `osv-scanner` for libraries. Say "no pattern matches", never "secure".

## Applying fixes

Edit only when the user asks. For a cloned URL, edit the clone named in the report and show `git diff`; never push, open pull requests or contact maintainers unless asked. When the user accepts a finding as intended, mark that line with a `crypto-audit: ignore` comment so later scans skip it.
