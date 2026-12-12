# Monitoring and collectors

> Skeleton page. Seeded from FEATURES keywords: Agents, SNMP, Monitoring list, NetFlow / sFlow.

## What this covers

- `install.sh` is idempotent, so re-run it to upgrade. It migrates an older `/opt/itops` install to `/opt/mmit` and installs the systemd unit `mmit.service` and the nginx TLS front end (self-signed until you replace it). After first login, set Settings → Base URL to `https://192.0.2.200` so agent and SNMP commands point at the right place.

- **Appliances (firewalls, F5, Gigamon, ExtraHop, switches)**: these **never** get an agent. They are monitored agentlessly through a vendor API with a read-only token, a read-only SSH account, or SNMP (there's a wizard with per-vendor least-privilege se…

## Operator notes (fill in later)

- Prerequisites
- Happy path
- Common failures
- Tenant vs platform-admin differences

## Related

- [Help index](README.md)
- [FEATURES](../FEATURES.md)
- [STATE_OF_BUILD](../STATE_OF_BUILD.md)
