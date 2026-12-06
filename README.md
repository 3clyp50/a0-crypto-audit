# Crypto Audit

Ask Agent Zero to audit any folder, file or Git repository for cryptographic vulnerabilities. It scans the code, checks every match in context, explains what is really at risk and proposes fixes as ready-to-apply diffs. It also inventories the RSA, ECC and Diffie-Hellman usage you will need to migrate to post-quantum cryptography.

## Install

Install **Crypto Audit** from the Plugin Hub, or paste `https://github.com/3clyp50/a0-crypto-audit` in **Plugins > Install**. There is nothing to configure and no dependency to install: the scanner uses only the Python standard library.

## Use

Open **Plugins**, find **Crypto Audit** and click **Open**. Enter a folder, file or Git URL (with an optional branch), choose how much to report, then click **Start audit**. A new chat opens with the request, so you can follow the agent and ask about any finding.

![The Crypto Audit page: a Git URL, report scope and the request it will send](screenshots/start.webp)

Or just ask in any chat:

- "Audit https://github.com/owner/repo for cryptographic vulnerabilities."
- "Run a crypto audit on /a0/usr/workdir/my-app and propose fixes."
- "Check the `release-2.4` branch of git@github.com:me/api.git for weak crypto."
- "Is ~/projects/server ready for post-quantum crypto?" (with A0 CLI or A0 Launcher connected, so Agent Zero can reach your computer)

Agent Zero loads the `crypto-audit` skill, runs the scanner through code execution, opens the flagged code to separate real issues from false positives, and replies with:

1. a verdict and a table of confirmed findings by severity,
2. a minimal diff for each fix, with the migration it needs (rotate keys, re-encrypt, rehash on next login),
3. a post-quantum inventory and migration path,
4. what the scan could not cover.

It edits files only when you ask. Git URLs are shallow-cloned into a temporary folder, so fixes can be shown as a `git diff` without touching your own checkout. Nothing is pushed.

![Agent Zero loads the crypto-audit skill and scans OWASP Juice Shop, with key material masked in the report](screenshots/scan.webp)

![The triaged report: prioritized findings with source evidence, lower-priority notes, post-quantum planning and scope](screenshots/report.webp)

## What it checks

| Severity | Rule | Examples |
| --- | --- | --- |
| Critical | `private-key` | PEM private keys committed to source |
| High | `keystore-file` | `.p12`, `.pfx`, `.jks` and `.keystore` files in the tree |
| High | `hardcoded-key` | Secrets and encryption keys in source (values are masked in the report) |
| High | `weak-cipher` | DES, 3DES, RC4, RC2, Blowfish, CAST, IDEA |
| High | `ecb-mode` | ECB mode, including Java's `Cipher.getInstance("AES")` default |
| High | `static-iv` | Hardcoded or zero IVs and nonces |
| High | `fast-password-hash` | Passwords hashed with MD5, SHA-1 or SHA-2 |
| High | `insecure-random` | `random`, `Math.random`, `java.util.Random`, `math/rand` for tokens, keys and salts |
| High | `weak-key-size` | RSA, DSA and DH keys of 1024 bits or less, curves below P-256 |
| High | `rsa-no-padding` | Textbook RSA |
| High | `tls-verification-disabled` | `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`, trust-all managers, `curl -k` |
| High | `legacy-tls` | SSLv2/v3, TLS 1.0 and 1.1 |
| High | `jwt-unverified` | `alg: none`, signature or expiry checks turned off |
| High | `deprecated-crypto-api` | `crypto.createCipher`, `mcrypt_*`, `ssl.wrap_socket`, `pycrypto` |
| Medium | `weak-hash` | MD5, SHA-1 and MD4 across Python, JS, Java, Go, C#, Ruby, PHP, C, Rust and Swift |
| Medium | `rsa-pkcs1v15-encryption` | RSA PKCS#1 v1.5 encryption padding |
| Medium | `weak-tls-ciphers` | RC4, 3DES, NULL, EXPORT and anonymous suites |
| Medium | `weak-kdf` | PBKDF2 under 100,000 iterations, bcrypt cost under 10, `EVP_BytesToKey` |
| Medium | `timing-unsafe-compare` | MACs and signatures compared with `==` |
| Medium | `static-salt` | Hardcoded salts |
| Low | `unauthenticated-mode` | CBC, CTR, CFB and OFB without a MAC |
| Info | `quantum-vulnerable` | RSA, ECDSA, ECDH, EdDSA, X25519 and DH usage to plan with CNSA 2.0 and NIST's ML-KEM / ML-DSA standards |

Comments, minified files, binaries, symlinks and dependency or build folders (`node_modules`, `vendor`, `dist`, `.venv` and similar) are skipped. Matches in tests, fixtures and examples are marked `[test]`.

When a match is intended, such as MD5 for a cache key, add a `crypto-audit: ignore` comment on that line and later scans will skip it. In Python, `hashlib.md5(data, usedforsecurity=False)` is recognized too.

## Privacy

The scan runs where Agent Zero's code execution runs: in Agent Zero, in a sandbox, or on your computer for host folders. Only the report, with secret values masked, and the code the agent opens for triage reach your chat model.

## Limits

This is a pattern scanner guided by an agent, not a formal verifier. It does not check dependency CVEs, compiled binaries, or constructs split across several lines, and a clean report means "no pattern matches", not "secure". Pair it with `pip-audit`, `npm audit` or `osv-scanner` for your libraries.

## Uninstall

Remove the plugin from **Plugins**. It creates no services or settings. Temporary clones live in the system temp folder (`crypto-audit-*`) and are cleared with it.

## Development

```bash
python -m pytest tests -q
```

## License

MIT
