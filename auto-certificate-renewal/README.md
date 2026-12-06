# Auto-Certificate-Renewal (ACR) · **BETA**

> **Beta software.** ACR works end to end in a lab, but it is new. Before you trust it with production certificates,
> read **[TESTING-STATUS.md](docs/TESTING-STATUS.md)**: every adapter, issuer and feature is marked **live-verified** (run against
> real equipment, with versions and dates), **simulated** (tests against fakes) or **theory / inferred** (vendor docs only).
> New installs start in **safe mode**: devices are read, never changed, until you turn safe mode off.
> Use at your own risk. See the repository's [LEGAL.md](../LEGAL.md).

One small server that gets TLS certificates and installs them on your network devices and servers, then renews them before
they expire. Public certificate lifetimes drop to 200 days (March 2026), 100 days (March 2027) and 47 days (March 2029).
ACR is built so nobody has to touch a certificate by hand.

| | |
|---|---|
| **Certificate authorities** | Let's Encrypt and other ACME CAs (DNS-01 with AWS Route 53), Microsoft AD CS (private CA). More in [CA-PROVIDERS.md](docs/CA-PROVIDERS.md) |
| **Live-verified devices** | Palo Alto PAN-OS (direct and through Panorama, including management certificates; **FIPS-CC tested on PAN-OS 11.1.6-h7**), FortiGate (**FIPS-CC tested on FortiOS 7.4.9**), F5 BIG-IP, Cisco IOS XE, Cisco FTD (FDM), pfSense, VyOS, MikroTik RouterOS, Microsoft IIS, nginx, Apache, PEM files over SSH |
| **Inferred / untested** | FortiManager, Cisco ASA, Cisco ACI (APIC), Juniper SRX, Aruba CX, NetScaler, Check Point, Strata Cloud Manager, vCenter, ESXi, NetApp ONTAP, iDRAC, iLO, Kubernetes, HAProxy, Tomcat, UniFi ([ADAPTERS.md](docs/ADAPTERS.md)) |
| **Safety** | Safe mode by default, read-back and served-certificate TLS check after every deploy, automatic rollback, hash-chained audit log, RBAC and two-person approvals, encrypted vault (HSM/TPM options) |
| **Runs on** | Ubuntu / Debian, RHEL / Rocky / Alma 8+, Docker / Podman, Windows (parse-checked) |

## Start here

1. **[REQUIREMENTS.md](docs/REQUIREMENTS.md)**: what you need before installing (server, DNS and IAM for Let's Encrypt, AD CS,
   device accounts and permissions), with a pre-flight checklist.
2. **[FIREWALL-REQUIREMENTS.md](docs/FIREWALL-REQUIREMENTS.md)**: every network flow, an egress allowlist and a sample rule set.
3. **[INSTALL.md](INSTALL.md)**: packages, installer script or container.
4. **[USAGE.md](USAGE.md)**: first certificate, first device, first deploy.
5. **[UPDATING.md](docs/UPDATING.md)**: `sudo acr update` installs signed releases, with backup and automatic rollback.

Every page footer shows the version and build date, with a **Get the latest version** link back to this folder.
What changed between versions: [CHANGELOG.md](CHANGELOG.md).

## Documentation

| Topic | Doc |
|---|---|
| What is proven, and how | [TESTING-STATUS.md](docs/TESTING-STATUS.md) |
| Architecture | [DESIGN.md](docs/DESIGN.md) |
| Device adapters and vendor limits | [ADAPTERS.md](docs/ADAPTERS.md) |
| New placement vs rotate in place (per vendor and binding) | [PLACEMENT.md](docs/PLACEMENT.md) |
| Palo Alto / Panorama / FortiGate API account setup, FIPS-CC steps | [VENDOR-API-SETUP.md](docs/VENDOR-API-SETUP.md) |
| Let's Encrypt + Route 53 | [SETUP-LETSENCRYPT.md](docs/SETUP-LETSENCRYPT.md) |
| AD CS private CA, Windows least privilege (JEA) | [ADCS.md](docs/ADCS.md) · [JEA.md](docs/JEA.md) |
| Scheduling, maintenance windows, groups | [SCHEDULING.md](docs/SCHEDULING.md) |
| Users, teams, approvals | [RBAC.md](docs/RBAC.md) |
| Key storage, FIPS 140-3 / NIST alignment | [KEY-STORAGE.md](docs/KEY-STORAGE.md) · [FIPS-NIST.md](docs/FIPS-NIST.md) |
| Post-quantum (PQC) compliance matrix: compliant vs lab-tested vs vendor-docs-only | [PQC-COMPLIANCE.md](docs/PQC-COMPLIANCE.md) |
| Encryption levels (RSA, ECDSA, ML-DSA) and which devices take each | [ENCRYPTION-LEVELS.md](docs/ENCRYPTION-LEVELS.md) |
| Backups and HA | [HA.md](docs/HA.md) |
| Discovery scan, CT monitoring, revocation | [DISCOVERY-CT-REVOCATION.md](docs/DISCOVERY-CT-REVOCATION.md) |
| Signed packages | [PACKAGING.md](docs/PACKAGING.md) |

## Tests

```sh
pip install -r requirements-dev.txt
python -m pytest -q          # unit + web tests, synthetic data only, no network
```

## Your data is not included

There are no customer data, real devices, keys or logs in this folder. Examples use `example.com` names and documentation or
RFC 1918 example addresses. A fresh install is empty: you add your own CAs, devices and users.

## License

Apache License 2.0, as part of [network-tools](../README.md). See [LICENSE](../LICENSE), [NOTICE](../NOTICE) and [LEGAL.md](../LEGAL.md).
