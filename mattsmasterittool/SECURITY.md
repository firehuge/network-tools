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

## Safe harbor

We consider good-faith security research conducted against your own self-hosted MMIT instance to be authorized. If you make a good-faith effort to avoid privacy violations, data destruction, and service disruption, and report findings privately through GitHub Security Advisories or the maintainer contact before public disclosure, we will not pursue legal action against you for your research. See `docs/security/security.txt` for machine-readable contact metadata.

## SBOM and release verification

Each signed public release attaches a CycloneDX 1.5 SBOM (`mmit-<version>.cdx.json`), a detached Ed25519 signature (`mmit-<version>.cdx.json.sig`), and a signed `SHA256SUMS` / `SHA256SUMS.sig` manifest. The signed manifest covers both installer archives (`.tar.gz` and `.zip`), `mmit-src`, the SBOM, the OpenAPI document, `release.json` and the public key; `SHA256SUMS.txt` is an identical copy kept for compatibility. Verify both with the pinned public key:

```bash
python3 scripts/sign_sums.py verify --pubfile mmit-release-ed25519.pub SHA256SUMS SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS
python3 scripts/sign_sums.py verify --pubfile mmit-release-ed25519.pub mmit-<version>.cdx.json mmit-<version>.cdx.json.sig
```

When a third-party dependency CVE does not affect MMIT, maintainers publish a CycloneDX VEX note based on `docs/security/VEX-TEMPLATE.cdx.json`.
