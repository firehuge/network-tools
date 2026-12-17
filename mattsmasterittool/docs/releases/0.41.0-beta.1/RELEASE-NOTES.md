# MMIT 0.41.0-beta.1 release notes (Public Beta)

MMIT is a public BETA. It works fully offline and bundles no licensed content. Everything below is beta unless it says otherwise.

This release follows 0.40.0-beta.1. Upgrade notes: [UPGRADE-NOTES.md](UPGRADE-NOTES.md). Testing matrix: [docs/test-cases/release-0.41.0-beta.1.md](../../test-cases/release-0.41.0-beta.1.md). Full list: [CHANGELOG.md](../../../CHANGELOG.md).

## Highlights

- **Check for updates never goes backwards.** About > Check for updates only offers a release that is newer than the one installed. Download and verify, Install, the root install helper, `python -m app.updates --from` and the server `upgrade.sh` all refuse an older or the same version. If the newest published release is older than the install, About says the install is ahead and offers nothing. A build that is not a published release shows a **Private build** warning. The check still runs only when someone clicks it, still verifies the SHA-256 list and its Ed25519 signature from GitHub Releases, and an administrator still installs through the root helper (with the disclaimer, now or at a scheduled time). The web app never runs as root.
- **Start here on every Home (B-73).** Each role's Home has a short Start here card (five or six plain steps for that role, 18 role lists). Steps tick themselves when MMIT can see them done (first device, first scan, more than one user, this week's timesheet). Only steps the person can open are shown. Hide it from the card; a Show button on Home brings it back.
- **Cleaner navigation (B-70).** Home plus six sections (Service Desk, Assets, Network & Servers, Security & Compliance, Business, Admin), each listing hubs with tab bars; Reports and the user menu are in the top bar. Every URL is unchanged.
- **ISSO roll-up on Security & Compliance (B-72).** Score cards, a Top 5 to fix list and a worst-first table on the hub Overview.
- **SNMP trap receiver (B-71, off by default).** SNMPv3 traps and informs on UDP 162 (or 1162 without the bind capability) using the SNMPv3 users already saved for polling. Link, reboot, authentication, HA, IPsec tunnel and power traps become de-duplicated alerts that clear on the recovery trap. Tunnel traps link to an IPsec tunnel only on an exact name, and PAN-OS make-before-break rekeys do not alert. See `docs/TRAPS.md`.
- **Device warnings no longer flap.** A device's status is the worst of each source's latest check, only admin-up / oper-down interfaces count as down, and the duplicate filter ignores uptime.
- **Config evidence for Linux and Windows (B-64).** Deterministic, offline parsers for Linux (sshd, sysctl, PAM, auditd, SELinux, crypto policies and more) and Windows (secedit, auditpol, registry, firewall, BitLocker, Defender, LAPS and more) give one cited record per STIG control. Results are proposals that a person signs off; error input never passes. 26 more deterministic network rules were added as well.
- **Business features (E-00, E-01, E-06, E-07, E-11).** Seven new business access groups, a capture pipeline with an optional SAM.gov feed (off by default, request budget capped), contracts with CLINs and modifications, timekeeping and labor distribution, and procure-to-pay with funded-balance checks.

## Not in this public release

These are held for a later release: WebAuthn / passkey sign-in, the Cisco IOS XE (Catalyst 8000V) read-only connector, and the pfSense IPsec real-status check. Cisco IOS / IOS XE devices are still supported through the generic read-only SSH path shown on About > Supported devices.

## FIPS

No FIPS behaviour changed in this release. FIPS items: tested on Rocky 9 FIPS; Rocky 10 untested.
