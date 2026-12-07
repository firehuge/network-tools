# Security policy

## Reporting a vulnerability

Open a regular issue on this repository: <https://github.com/firehuge/network-tools/issues/new>

Prefix the title with the tool name, for example `[ACR] certificate import fails closed`.

In the issue, name the affected tool, the version, and the impact in general terms. Do **not** post exploit code, secrets, or step-by-step reproduction in the public issue. A maintainer will follow up privately for details.

Do not attach real firewall configurations, tech-support files, certificates with private keys, logs, or other customer data. Redact or synthesize any data first.

We aim to acknowledge reports within 5 business days.

### Tool folders and title prefixes

| Folder | Title prefix |
|---|---|
| auto-certificate-renewal | `[ACR]` |
| crowdstrike-firewall-log-viewer | `[CrowdStrike Firewall Log Viewer]` |
| firewall-conversion-tool | `[Firewall Conversion Tool]` |
| flowmapper | `[FlowMapper]` |
| gp-log-viewer | `[GP Log Viewer]` |
| ipsec-tunnel-maker | `[IPSEC Tunnel Maker]` |
| paat | `[PAAT]` |
| pan-physical-upgrade | `[PAN Physical Upgrade]` |
| tsf-reader | `[TSF Reader]` |

If you can, also add the `security` label and the matching folder label.

## Supported versions

Only the latest release of each tool is supported.

## Handling of your data

These tools are designed to run locally. The single-page tools (FlowMapper, TSF Reader, GP Log Viewer, PAN Physical Upgrade Planner) keep everything in your browser and make no network requests. PAAT and Auto-Certificate-Renewal run on your own server or container and store their data there; they send nothing to the maintainers.

Tech-support files, logs and configurations can contain secrets and customer data. Handle them under your organization's policies.
See [LEGAL.md](LEGAL.md), including the requirement that your security team approves the tools before use.
