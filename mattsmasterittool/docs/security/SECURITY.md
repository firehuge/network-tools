# Security Policy

## Supported Versions

Matt's Master IT Tool (MMIT) is currently in **Public Beta (`0.x-beta`)**. Security fixes are applied to the latest public beta release on `github.com/firehuge/network-tools`.

| Version | Supported |
|---|---|
| Latest `0.x-beta` release | Yes |
| Older `0.x-beta` releases | No (upgrade to latest) |

## Verifying Releases

Every public beta release includes:
- Ed25519 detached signatures (`.sig`) for release archives, `release.json`, and the CycloneDX 1.5 SBOM (`mmit-<version>.cdx.json`).
- SHA-256 checksums (`SHA256SUMS` + `SHA256SUMS.sig`).
- Built-in updater downgrade protection (`app.updates` refuses releases older than or equal to the installed version unless `MMIT_ALLOW_DOWNGRADE=yes` is set by root).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for a security vulnerability.

1. Use **GitHub Private Vulnerability Reporting** (Security Advisories) on `github.com/firehuge/network-tools`, or check `docs/security/security.txt`.
2. Include the MMIT version, deployment OS/FIPS mode, reproduction steps or proof-of-concept, and expected impact.
3. We aim to acknowledge reports within **72 hours**, triage and reproduce within **7 days**, and ship a patched signed release with an updated CycloneDX SBOM and VEX entry as soon as verified.
