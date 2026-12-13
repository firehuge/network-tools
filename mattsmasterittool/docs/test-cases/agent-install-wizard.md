# Add Agent wizard (pinned TLS, offline bundles, live status)

Run against a temporary MMIT started with a self-signed HTTPS certificate on its own port, never the production lab MMIT.

| # | Case | Expected |
|---|---|---|
| 1 | Linux RPM, Trust MMIT's certificate: run the generated one-liner on Rocky 9 / 10 | installer SHA-256 verified, ca.pem fingerprint equals the pin, agent enrolls, service runs as `mmit-agent`, unit has `--ca-file`, status page shows used / connected |
| 2 | Offline bundle from /monitoring/agents/bundle/linux | `sha256sum -c SHA256SUMS` passes, install with token + pin works with nothing downloaded except enrollment |
| 3 | Wrong MMIT_CA_SHA256 | "NOT installed ... does not match", no service, no files |
| 4 | Ubuntu token used on a Windows / macOS host (and the reverse) | enrollment refused with 403 and a plain reason, nothing installed |
| 5 | System-CA mode against a self-signed certificate | curl / Invoke-WebRequest TLS error, nothing installed |
| 6 | Used token | 401 "MMIT rejected the enrollment token", nothing installed |
| 7 | Windows pinned one-liner from WinRM and from an elevated console | compiled certificate policy downloads the installer, pin verified, scheduled task `MMIT Agent` (SYSTEM, every minute), heartbeats over pinned TLS |
| 8 | Failed Windows enrollment | no agent.key (or none with content), no scheduled task, friendly message |
| 9 | Generate install command with a cold certificate cache on a single-process HTTPS MMIT | command returned immediately with the pinned fingerprint |
