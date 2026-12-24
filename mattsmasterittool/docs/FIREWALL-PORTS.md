# MMIT Firewall & Network Port Requirements

**Applies to:** Matt's Master IT Tool (MMIT) Public Beta (`0.54.0-beta.1`+)  
**Audience:** Network engineers, firewall administrators, and ISSOs deploying MMIT into segmented or air-gapped networks.

All ports below use **industry-standard defaults**. Only open the rules needed for the features, agents, and integrations you actually enable — MMIT is offline-first and makes **zero** external connections unless an administrator explicitly configures an integration or clicks **Check for updates**.

> **Custom Ports:** MMIT supports custom per-asset ports (`device_creds.port` for SSH, appliance HTTPS APIs, WinRM, and SNMP, plus `certs.port` for TLS certificate probes) when your environment runs management interfaces on non-standard ports.

---

## 1. Inbound to the MMIT Server (Required & Optional Listeners)

| Feature / Source | Direction | Protocol | Default Port | Notes |
|---|---|---|---|---|
| **Web UI, Customer Portal, REST API (`/api/v1/*`) & Inbound Webhooks** | Clients / External callers -> MMIT Reverse Proxy | **TCP** | **443** | Terminates TLS 1.3 at Nginx/Caddy and proxies to `127.0.0.1:8000` (never expose port `8000` directly). Includes opt-in HMAC-verified inbound callbacks (`/api/v1/integrations/itential/callback`, PagerDuty webhooks) with no extra inbound ports. |
| **MMIT Agents** (Linux, macOS, Windows) | Managed endpoints -> MMIT Server | **TCP** | **443** *(or custom proxy port **8443**)* | **Outbound-only** from endpoints (`agent/mmit_agent.py`, `agent/mmit-agent.sh`, `agent/mmit-agent.ps1`) for enrollment, telemetry suite check-ins (B-92: `/api/agent/telemetry`), host firewall desired-state polling & drift reporting (B-91), approval-gated service restart job polling & reporting (B-94: `/api/agent/service-restart/*`), and signed agent self-updates. **Zero inbound ports needed on endpoints.** |
| **MMIT Container & Kubernetes Agents** (Node DaemonSet & Sidecar) | Container nodes / pods -> MMIT Server | **TCP** | **443** | **Outbound-only** HTTPS (`agent/mmit_container_agent.py`) to `POST /api/v1/containers/checkin` with `X-Agent-Token`. Monitor-only by default; zero inbound ports needed on nodes or pods. |
| **SNMP Trap Receiver** *(optional, `ITOPS_TRAPS=1`)* | Network devices / servers -> MMIT Server | **UDP** | **162** | Standard SNMP trap port. When running unprivileged, MMIT falls back to **UDP 1162** (redirect `162 -> 1162` at host firewall or grant `cap_net_bind_service`). SNMPv3 `authPriv` recommended. |
| **Syslog Receiver** *(optional, `ITOPS_SYSLOG_PORT`)* | Network devices / servers -> MMIT Server | **UDP / TCP** | **5514** *(or **514** via redirect)* | Defaults to `5514` for non-root operation; redirect standard **UDP/TCP 514 -> 5514** if devices cannot target `514`. |
| **NetFlow v5 / v9 / IPFIX** *(optional, `ITOPS_NETFLOW_PORT`)* | Routers / Firewalls -> MMIT Server | **UDP** | **2055** | Set `ITOPS_NETFLOW_PORT=0` to disable. |
| **sFlow** *(optional, `ITOPS_SFLOW_PORT`)* | Switches / Routers -> MMIT Server | **UDP** | **6343** | Set `ITOPS_SFLOW_PORT=0` to disable. |

> **0.49 Feature Port Summary (B-91 / B-92 / B-93 / B-94):**
> - **B-91 (Host-Based Firewall Controller), B-92 (Agent Telemetry Suite), and B-94 (Approval-Gated Service Restarter)** all ride over the existing **outbound-only** agent HTTPS channel (**TCP 443**, or custom reverse-proxy port **8443**) from managed endpoints to the MMIT server — **no new inbound ports** are opened on managed hosts or on the MMIT server.
> - **B-93 (Perimeter vs. Host Exposure Cross-Check)** is a read-only correlation engine operating entirely over already-ingested perimeter firewall analyses and host telemetry inside MMIT — **no new network ports** are required.

---

## 2. Outbound from MMIT Server to Internal Managed Devices & OSes

| Device / Target Type | Direction | Protocol | Standard Port | Custom Port? | Purpose |
|---|---|---|---|---|---|
| **Active Directory / LDAP** *(optional)* | MMIT -> Domain Controllers | **TCP** | **636** *(LDAPS)* | Yes | Read-only AD/LDAP directory sync, group lookups, and internal DNS zone discovery (`389` LDAP/StartTLS if LDAPS is unavailable). |
| **Ansible Automation Runner** *(opt-in, `MMIT_ANSIBLE_ENABLED=1`)* | MMIT -> Managed hosts / devices | **TCP** | **22** *(SSH)*, **5986** *(WinRM HTTPS)* | Yes | Opt-in playbook execution (`--check` default) against Linux/network targets over SSH or Windows targets over WinRM HTTPS (`5985` HTTP only if explicitly configured). |
| **Cisco FTD / FMC / DNA Center / SD-WAN** | MMIT -> Controllers / Appliances | **TCP** | **443** | Yes | HTTPS REST API inventory and compliance evidence. |
| **Cisco IOS-XE / Switches / Routers / WLC** | MMIT -> Cisco devices | **TCP** | **22** *(SSH)*, **443** *(RESTCONF)*, **830** *(NETCONF)* | Yes | Config backup, switch-port catalog fulfillment, and compliance checks. |
| **F5 BIG-IP** | MMIT -> BIG-IP | **TCP** | **443** *(iControl REST)*, **22** *(SSH)* | Yes | VIP/pool inventory, certificate monitoring, compliance checks, and catalog actions. |
| **Fortinet FortiGate** | MMIT -> FortiGate / FortiManager | **TCP** | **443** *(API)*, **22** *(SSH)* | Yes | REST API + SSH config backup, compliance rollups, and approval-gated rules. |
| **Juniper Junos / vSRX / EX / SRX** | MMIT -> Junos devices | **TCP** | **830** *(NETCONF)*, **22** *(SSH)* | Yes | NETCONF-over-SSH (`830`) for EoL/logs/config/dry-run/rollback hardening + SSH (`22`). |
| **Linux / Unix Servers** (RHEL, Rocky, Ubuntu, Debian) | MMIT -> Servers | **TCP** | **22** | Yes | Agentless SSHv2 compliance collection, patching checks, config capture, and approval-gated Service Catalog actions. |
| **MikroTik RouterOS / VyOS / Other Network Gear** | MMIT -> Routers / Switches | **TCP** | **22** *(SSH)*, **443** *(HTTPS)* | Yes | Config backup and inventory. |
| **Palo Alto PAN-OS** | MMIT -> Firewalls / Panorama | **TCP** | **443** *(API)*, **22** *(SSH)* | Yes | XML/REST API + SSH config backup, compliance rollups, and approval-gated rules. |
| **pfSense / OPNsense** | MMIT -> Firewalls | **TCP** | **443** *(HTTPS)*, **22** *(SSH)* | Yes | Config backup, compliance rollups, and rule management. |
| **Reachability / Up-Down Probes** *(optional)* | MMIT -> Managed assets | **ICMP** | Echo Request / Reply | N/A | Availability / latency health checks. |
| **DCIM Redfish / BMC & Smart PDU Polling** (Dell iDRAC, HPE iLO, Lenovo XCC, Supermicro, Cisco UCS, APC, Raritan, Eaton, Vertiv) | MMIT -> BMCs / PDUs | **TCP** | **443** (Redfish HTTPS) / **22** (PDU SSH) | Yes | Out-of-band rack power (watts), inlet/chassis thermal sensors, fan health, and hardware status (read-only). |
| **SNMP Polling** (switches, routers, firewalls, servers, PDUs/UPS) | MMIT -> Managed assets | **UDP** | **161** | Yes | Inventory, interface stats, health & compliance polling (SNMPv3 `authPriv` preferred; v2c optional). |
| **TLS Certificate Expiry Probes (`certmon`)** | MMIT -> Internal/External TLS endpoints | **TCP** | **443** *(or target port)* | Yes | Read-only TLS handshake inspection to track expiring certificates. |
| **Windows Servers & Active Directory** (WinRM) | MMIT -> Windows hosts | **TCP** | **5986** *(HTTPS)* | Yes | WinRM over HTTPS for Windows compliance checks and approval-gated internal CA certificate issuance (`5985` HTTP only if unencrypted WinRM is explicitly configured). |

---

## 3. Outbound from MMIT Server to Core Infrastructure Services

| Service | Direction | Protocol | Standard Port | Purpose |
|---|---|---|---|---|
| **DNS Resolution** | MMIT -> Internal DNS | **UDP / TCP** | **53** | Hostname resolution and SSRF pinned-IP validation. |
| **NTP Time Sync & Drift Checks** | MMIT -> NTP Servers | **UDP** | **123** | Clock accuracy for audit timestamps, MFA/TOTP, and OIDC/JWT validation. |
| **PostgreSQL Database** *(optional enterprise backend)* | MMIT -> PostgreSQL Server | **TCP** | **5432** | Required only when using external PostgreSQL over TLS (`sslmode=verify-full`); default SQLite/SQLCipher requires no DB port. |
| **SMTP Email Alerts & Reports** *(optional)* | MMIT -> Mail Relay | **TCP** | **587** *(STARTTLS)* / **465** *(SMTPS)* | Alert notifications and scheduled report delivery (`25` only for internal relays). |
| **Syslog / SIEM Audit Forwarding** *(optional, B-04)* | MMIT -> SIEM | **UDP / TCP** | **514** *(or **6514** TLS)* | Forwards hash-chained MMIT audit events in CEF or RFC 5424 format. |

---

## 4. Outbound from MMIT Server to Optional External / Cloud Integrations

All external integrations are **opt-in and disabled by default**, communicating exclusively over **HTTPS (TCP 443)** (or loopback `11434` for local Ollama):

| Integration Category | Direction | Protocol / Port | Destinations (Only If Configured) |
|---|---|---|---|
| **AI Compliance Evaluator** *(optional, B-23, off by default)* | MMIT -> Local / BYO LLM | **TCP 11434** *(loopback Ollama)* / **TCP 443** *(HTTPS BYO)* | Localhost Ollama (`127.0.0.1:11434`) or admin-configured OpenAI-compatible HTTPS endpoint; gated by admin kill switch, SSRF controls, and pre-egress redaction |
| **BYO MCP Connector (Outbound Streamable-HTTP)** *(optional, B-16, off by default)* | MMIT -> Admin-Registered MCP Servers | **TCP 443** | Admin-registered HTTPS Streamable-HTTP JSON-RPC 2.0 MCP endpoints (SSRF-hardened; private IPs/redirects blocked; offline JSON import requires zero outbound ports) |
| **Certificate Automation (ACME)** | MMIT -> ACME CA | **TCP 443** | Let's Encrypt or internal ACME CA |
| **ChatOps Alerting** *(off by default)* | MMIT -> SaaS Webhook / Bot APIs | **TCP 443** | Microsoft Teams (`outlook.office.com` / Power Automate), Slack (`hooks.slack.com` / `slack.com/api`) |
| **CISA KEV Catalog Feed** *(optional, off by default)* | MMIT -> CISA KEV Feed | **TCP 443** | `cisa.gov`, `raw.githubusercontent.com/cisagov` (HTTPS-only allowlist + SSRF guard; manual JSON upload requires zero outbound ports) |
| **External Off-Box Backups** *(off by default)* | MMIT -> Backup targets | **TCP 443** (S3 / MinIO / GCS / Azure Blob), **TCP 22** (SFTP), **TCP 990 / 21** (FTPS) | Device config exports (`cfgexport`) and MMIT self-backup archive mirroring (`selfbackup`) |
| **Cloud Inventory, Posture & Public DNS** *(off by default)* | MMIT -> Cloud APIs | **TCP 443** | AWS (EC2/IAM/S3/CloudTrail/KMS/Route 53), Cloudflare, Google Cloud (GCP Compute/IAM/Storage), Microsoft Azure (ARM/Graph, Commercial & Azure Gov) |
| **CrowdStrike Falcon (Read-Only Inventory)** *(off by default)* | MMIT -> Falcon Cloud API | **TCP 443** | `api.crowdstrike.com`, `api.us-2.crowdstrike.com`, `api.eu-1.crowdstrike.com`, `api.laggar.gcw.crowdstrike.com` (GovCloud); strict allowlist + SSRF guard |
| **End-of-Life (EoL) Lifecycle Catalog** *(optional, off by default)* | MMIT -> EoL Catalog Feed | **TCP 443** | `endoflife.date` (HTTPS-only allowlist + SSRF guard; manual JSON upload requires zero outbound ports) |
| **Enterprise SSO (OIDC)** | MMIT -> Identity Provider | **TCP 443** | ADFS, Keycloak, Microsoft Entra ID, Okta (OIDC discovery, JWKS, token exchange) |
| **GSA CALC+ Rate Benchmarking** *(optional, E-05, user-initiated only)* | MMIT -> Federal Data API | **TCP 443** | `calc.gsa.gov` (off by default; SSRF-hardened, manual click only) |
| **Itential Automation Platform** *(off by default)* | MMIT <-> Itential API | **TCP 443** | Admin-configured HTTPS Itential webhook endpoint (SSRF-hardened outbound triggers; HMAC-verified inbound callback rides on existing TCP 443 reverse proxy at `/api/v1/integrations/itential/callback`) |
| **ITSM / CMDB / Incident Management** *(off by default)* | MMIT -> SaaS / Self-Hosted APIs | **TCP 443** | Cisco Meraki, Jira (Cloud/Server), Juniper Mist, NetBox, PagerDuty (`api.pagerduty.com`, `events.pagerduty.com`), ServiceNow |
| **Certificate Transparency Shadow-Cert Discovery** *(off by default)* | MMIT -> CT Log APIs | **TCP 443** | Cert Spotter (`api.certspotter.com`, primary) and `crt.sh` (fallback); allow-listed HTTPS with streaming size cap |
| **Network Intelligence (RPKI / ASN / RDAP / Cloud Egress)** *(off by default)* | MMIT -> Public Net-Intel APIs | **TCP 443** | RDAP (`rdap.org`), RIPEstat (`stat.ripe.net`), AWS (`ip-ranges.amazonaws.com`), Google Cloud (`www.gstatic.com`), Cloudflare (`www.cloudflare.com`), IPinfo (`ipinfo.io`), PeeringDB (`www.peeringdb.com`), GitHub Releases (`api.github.com`); SQLite-cached |
| **Threat-Intel IP Enrichment** *(off by default)* | MMIT -> Threat-Intel APIs | **TCP 443** | AbuseIPDB (`api.abuseipdb.com`), AlienVault OTX (`otx.alienvault.com`), ARIN RDAP (`rdap.arin.net`), GreyNoise (`api.greynoise.io`), IPinfo (`ipinfo.io`), Shodan InternetDB (`internetdb.shodan.io`), abuse.ch ThreatFox (`threatfox-api.abuse.ch`), URLhaus (`urlhaus-api.abuse.ch`), MalwareBazaar (`mb-api.abuse.ch`), VirusTotal (`www.virustotal.com`); public IPs only (RFC1918/loopback/reserved refused) |
| **Domain & Email Security Posture (DoH)** *(off by default)* | MMIT -> Cloudflare DoH | **TCP 443** | `cloudflare-dns.com` (zero-key DNSSEC, CAA, MX, SPF, DMARC, MTA-STS / CISA BOD 18-01 checks) |
| **Upstream Cloud & SaaS Outage Radar** *(off by default)* | MMIT -> Public Status APIs | **TCP 443** | `www.githubstatus.com`, `www.cloudflarestatus.com`, `status.cloud.google.com`, `status.atlassian.com`, `status.hashicorp.com`, `status.twilio.com`, `status.digitalocean.com` (zero-key, strict allow-list) |
| **External Status-Page Sync (UptimeRobot)** *(off by default)* | MMIT -> UptimeRobot API v2 | **TCP 443** | `api.uptimerobot.com` (opt-in Read-Only API key, strict allow-list + 2 MiB streaming cap) |
| **Vulnerability & Federal Feeds** *(off by default)* | MMIT -> Public Feeds | **TCP 443** | CISA KEV (`www.cisa.gov`), Federal Register (`www.federalregister.gov`), FIRST EPSS (`api.first.org`), Grants.gov (`api.grants.gov`), NIST NVD 2.0 (`services.nvd.nist.gov`), OSV.dev (`api.osv.dev`) |
| **Market & Competitor Intelligence** *(optional, user-initiated only)* | MMIT -> Federal Data APIs | **TCP 443** | `api.usaspending.gov` (no key required) and `api.sam.gov` (optional user-supplied API key); never auto-polled in the background |
| **Opportunity Radar & Watchlist** *(optional, user-initiated only)* | MMIT -> Federal / SLED Feeds | **TCP 443** | `api.sam.gov` (optional user API key), `api.usaspending.gov` (no key), and admin-configured HTTPS SLED open-data/RSS/JSON/CSV or BYOK aggregator endpoints (SSRF-hardened; offline import requires zero outbound ports) |
| **Outbound Webhooks & Report Delivery** | MMIT -> Webhook Target | **TCP 443** | Administrator-configured HTTPS endpoints (SSRF-hardened; HTTP/redirects/private IPs blocked by default) |
| **Signed Update Checks** *(manual click only)* | MMIT -> GitHub | **TCP 443** | `github.com/firehuge/network-tools` (only when an admin clicks **About > Check for updates**) |

---

## 5. Maintenance Rule

Whenever a new agent, listener, vendor connector, or external integration is added to MMIT, update this document (`docs/FIREWALL-PORTS.md`) and `docs/security/MMIT-PPSM.md` in the same release.

> **Note (B-95 Application Path Tracing):** Read-only offline hop correlation over cached DNS, firewall, load balancer, and host snapshots — requires **zero** new network ports.

- **`api.gsa.gov` (TCP 443, opt-in):** Live GSA Per Diem v2 federal travel lodging & M&IE locality rates for GovCon Travel ODC estimation (`/pricing/per-diem`, `/api/v1/pricing/per-diem`).
- **`api.bls.gov` & `date.nager.at` (TCP 443, opt-in):** Live BLS Public Data API v1 CPI-U labor escalation (`CUUR0000SA0`) and US Federal Holidays calendar for multi-year GovCon BOE escalation & DCAA net billable-hours modeling (`/pricing/escalation`, `/api/v1/pricing/escalation`).
- **`api.fiscaldata.treasury.gov` (TCP 443, opt-in):** Live US Treasury Fiscal Data average interest rates for CAS 414 / FAR 31.205-10 FCCM and FAR 32.907 Prompt Payment Act calculations (`/pricing/treasury`, `/api/v1/pricing/treasury`).
- **`raw.githubusercontent.com` (TCP 443, opt-in):** Zero-key MITRE ATT&CK STIX 2.1 catalog version index (`mitre-attack/attack-stix-data`) for the Network Defense Coverage Matrix (`/network/intel`, `/api/v1/network/intel/mitre-attack`).
| OpenSSF Scorecard OSS Supply-Chain Risk Grader (`api.securityscorecards.dev`) | TCP 443 (HTTPS) | Outbound (MMIT -> Internet, opt-in) | Zero-key 0-10 supply-chain security scoring for GitHub SBOM dependencies |
- **`api.github.com` (`/meta`, TCP 443, opt-in):** Zero-key official GitHub Meta IP ranges (`actions`, `hooks`, `git`, `api`, `web`, `packages`, `dependabot`) for Cloud Egress Prefix Match & Firewall Allowlist EDLs (`/network/intel`, `/api/v1/network/intel/cloud-edl`).
| PyPI & npm SBOM Registry Drift Checker (`pypi.org`, `registry.npmjs.org`) | TCP 443 (HTTPS) | Outbound (MMIT -> Internet, opt-in) | Zero-key package latest-version drift & SPDX license metadata lookups |
- **`www.spamhaus.org`, `check.torproject.org`, `rules.emergingthreats.net`, `cinsscore.com` (TCP 443, opt-in):** Zero-key public firewall blocklist feeds (Spamhaus DROP, Tor Exit Nodes, Emerging Threats Compromised IPs, CINSscore Badguys) feeding MMIT's 6-vendor Firewall EDL generator (`/network/intel`, `/api/v1/network/intel/public-blocklist-sync`).
