# Changelog

All notable changes to SRX Config Studio. The page footer shows the version and build date.

## 0.2.0-beta.1 - 2026-12-29

First Public Beta in network-tools.

- Published with a **Get the latest version** link, documentation and screenshots.
- The built-in sample now uses only documentation address ranges and obviously fake secrets.
- Fixed: address objects in configurations loaded as `display set` output were not recognized.
- Improved masking and redaction for SNMP communities, AAA secrets, SSH keys, private keys and other secrets.
- Corrected the details for `junos-ping` and `junos-talk`, and removed predefined application details that could not be confirmed.
- Loading another configuration hides secrets again.

## 0.1.0 - 2026-12-29

Initial version: offline viewing and editing, change-command and full-configuration exports, redacted copy and Excel export.
