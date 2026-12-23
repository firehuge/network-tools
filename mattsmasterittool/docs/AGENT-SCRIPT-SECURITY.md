# MMIT Agent Script Runner — Security Architecture & Controls

**Applies to:** MMIT Public Beta (`0.65.0-beta.1`) · **Module:** `app/p4/agent_scripts.py`, `agent/mmit_agent.py`, `agent/mmit-agent.ps1`

MMIT's Agent Script Runner lets operators execute a built-in library of 20 common IT troubleshooting and maintenance scripts (10 Linux Bash, 10 Windows PowerShell) plus custom authored scripts over the existing outbound-443 pull agent. Because remote script execution is a high-privilege capability, it is designed **fail-closed and off-by-default** to satisfy US federal and enterprise security standards.

---

## 1. Defense-in-Depth Controls

| Control Layer | Enforcement Mechanism |
|---|---|
| **Dual Opt-In (Off by Default)** | Remote script execution is disabled on every host until **both** (1) an Admin enables script execution on the host record in MMIT **and** (2) the local host sets `MMIT_ALLOW_SCRIPTS=1` or creates the local `allow-scripts` sentinel file. Neither side alone can trigger execution. |
| **Role-Based Access Control (RBAC)** | Strictly restricted to `Admin` and `Server` roles with server-side per-tenant (`org_id`) isolation. Help Desk, Network, Auditor, and read-only roles cannot author, approve, or run scripts. |
| **Separation of Duties (Two-Person Approval)** | Built-in `read_only` diagnostic scripts support 1-click execution. All `maintenance` scripts and **all custom scripts** require a second authorized operator to approve the exact script version before dispatch (self-approval is blocked server-side). |
| **Cryptographic Integrity & Job Signing** | Every script body is pinned by **SHA-256** digest (`content_sha256`, 64 KB size cap). Dispatched jobs carry an **HMAC-SHA256** signature verified by the agent before execution; any content or parameter mismatch is rejected and logged. |
| **Bounded Execution & Output** | Strict per-job wall-clock timeout and bounded `stdout`/`stderr` capture prevent runaway processes or database exhaustion. No interactive shell or arbitrary command-line injection is exposed. |
| **Tamper-Evident Audit & Compliance Evidence** | Every create, edit, approval, dispatch, completion, and rejection writes to MMIT's hash-chained audit log and emits structured compliance evidence automatically. |

---

## 2. US Federal & Industry Standards Mapping

| Standard | Control IDs | How MMIT Satisfies the Control |
|---|---|---|
| **NIST SP 800-53 Rev 5** | `AC-5` (Separation of Duties), `AC-6` (Least Privilege) | Two-person approval for maintenance & custom scripts; Admin/Server RBAC + local host opt-in sentinel. |
| **NIST SP 800-53 Rev 5** | `CM-7` (Least Functionality), `CM-3` (Configuration Change Control) | Off by default per host; versioned script library with explicit approval gate and run history. |
| **NIST SP 800-53 Rev 5** | `SI-7` (Software, Firmware, and Information Integrity) | Dual-side SHA-256 script content pinning + HMAC-SHA256 job signature verification on the agent. |
| **NIST SP 800-53 Rev 5** | `AU-2` / `AU-3` / `AU-9` (Audit Events & Protection) | Hash-chained audit log recording actor, approver, target host, script SHA-256, exit code, and timestamps. |
| **DISA ASD STIG & OWASP ASVS L2** | Input validation, CSRF, strict CSP, zero secrets in logs | CSRF token required on all mutations, `style-src-attr 'none'` / zero inline `<script>`, bounded payloads, and automated `bandit -ll` `0`-finding CI gate. |

---

## 3. Operational Recommendations for Enterprise & Regulated Enclaves

1. **Keep `allow-scripts` disabled on domain controllers and Tier-0 assets** — only enable the local sentinel on servers where remote troubleshooting or maintenance is explicitly authorized.
2. **Use built-in `read_only` scripts first** for triage (disk/inode, listening ports, NTP drift, local TLS cert expiry, failed services, Windows Event Log errors) before authoring custom maintenance scripts.
3. **Pair with Vendor Ticket Diagnostics (`POST /cases/{cid}/pull-diagnostics`)** when escalating incidents so redacted config and telemetry bundles carry SHA-256 manifests and never leak private keys, PSKs, or credentials.
