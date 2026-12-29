# CI security gates (B-84)

MMIT runs automated application-security and supply-chain checks in GitHub Actions. All workflows declare
least-privilege `permissions` (`contents: read` by default).

> **Where the workflows live:** the reviewed workflow files are kept in `docs/security/workflows/`
> (`security.yml`, `release-provenance.yml`) rather than `.github/workflows/`, because the repository token used to
> push does not yet have the GitHub `workflow` scope. Copying or moving them into `.github/workflows/` activates
> GitHub Actions once the GitHub token has the `workflow` scope:
>
> ```
> mkdir -p .github/workflows
> cp docs/security/workflows/security.yml .github/workflows/security.yml
> # public release repository only:
> cp docs/security/workflows/release-provenance.yml .github/workflows/release-provenance.yml
> ```
>
> `tests/test_b84_ci_security.py` checks the templates in `docs/security/workflows/`.

## `security.yml` (`docs/security/workflows/security.yml`)

Triggers: push to `main`, pull requests, a weekly schedule, and manual `workflow_dispatch`.

| Job | Tools | Fails when |
|---|---|---|
| SAST | Bandit (`-r app scripts -ll -ii`), Semgrep (`p/python`, `p/owasp-top-ten`, `--severity ERROR --error`) | Bandit reports a medium-or-higher finding that is not in the reviewed baseline `docs/security/bandit-baseline.json`, or Semgrep reports an ERROR-severity finding |
| SCA / SBOM CVE gate | `pip-audit` on `install/requirements.txt` and on the installed environment; `scripts/gen_sbom.py --dep-check` (CycloneDX 1.5); `trivy sbom --severity HIGH,CRITICAL --exit-code 1 --vex docs/security/vex.json` | Any known vulnerability in dependencies, or a HIGH/CRITICAL CVE in the SBOM that VEX does not mark not affected |
| DAST | Ephemeral MMIT on `127.0.0.1:8000` with a throwaway data directory; OWASP ZAP baseline (`zap-baseline.py -c rules.tsv`) | ZAP reports a WARN or FAIL alert not listed in `.zap/rules.tsv` |

Reports (Bandit JSON/TXT, Semgrep JSON, pip-audit JSON, SBOM, Trivy JSON, ZAP HTML/JSON) are uploaded as workflow artifacts.

Local equivalents:

```
bandit -r app scripts -ll -ii -b docs/security/bandit-baseline.json
semgrep scan --config p/python --config p/owasp-top-ten --metrics=off --severity ERROR --error .
pip-audit -r install/requirements.txt
python3 scripts/gen_sbom.py --output sbom.cdx.json --dep-check
trivy sbom --severity HIGH,CRITICAL --exit-code 1 --vex docs/security/vex.json sbom.cdx.json
```

Reviewed findings and their justifications: [bandit-suppressions.md](bandit-suppressions.md). There are no silent
`# nosec` comments; every Semgrep `nosemgrep` comment carries a reason and points to that document.

## VEX triage (`docs/security/vex.json`)

`vex.json` is an OpenVEX v0.2.0 document. When pip-audit or Trivy reports a CVE:

1. Confirm the affected package and version are actually in the SBOM.
2. Decide whether the vulnerable code path is reachable in MMIT (configuration, features used, input sources).
3. If it is reachable, upgrade the dependency and re-run the gate.
4. If it is not reachable, or already mitigated, add a statement with `vulnerability.name`, `products`,
   `status` (`not_affected`, `affected`, `fixed`, `under_investigation`) and, for `not_affected`, a
   `justification` such as `vulnerable_code_not_in_execute_path`. Record the reasoning in `impact_statement`.
5. Re-run `trivy sbom --vex docs/security/vex.json` to confirm the gate result.

At the time of writing, pip-audit and Trivy (all severities) reported no vulnerabilities, so `statements` is empty.

## Release gate (`scripts/build_beta_release.sh`)

The release build refuses to continue unless `VERSION`, `app/meta.py` (`APP_VERSION`), `README.md` and the
`CHANGELOG.md` release heading agree, the working tree is clean and the public scrub audit passes. It then generates
the CycloneDX 1.5 SBOM with `scripts/gen_sbom.py --dep-check`, writes `SHA256SUMS`, and (with `--sign`) the
Ed25519-signed `SHA256SUMS` / `SHA256SUMS.sig`. The signed list covers both installer archives, `mmit-src`, the SBOM,
the OpenAPI document, `release.json` and the public key. It excludes signature files and the checksum files themselves.
`SHA256SUMS.txt` is an identical copy kept for compatibility.

## SLSA build provenance (`release-provenance.yml`)

`docs/security/workflows/release-provenance.yml` is the template for the public release repository
(`firehuge/network-tools`). It runs when a release is published (or manually with a tag), downloads that release's
assets and creates GitHub/Sigstore build provenance attestations with `actions/attest-build-provenance@v2`
(`permissions: contents: read, id-token: write, attestations: write`). This complements, and does not replace, the
Ed25519 `.sig` signature.

Users verify a downloaded asset with:

```
gh attestation verify <asset> --repo firehuge/network-tools
python3 scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify SHA256SUMS SHA256SUMS.sig
```

The private source repository does not publish release assets, so the provenance workflow is kept there as the
reviewed template.
