# MMIT Data-Flow & Trust-Boundary Architecture

**Applies to:** Matt's Master IT Tool (MMIT) Public Beta (`0.47.0-beta.1`)  
**Scope:** Formal data-flow and trust-boundary reference for cyber / ISSO review (pairs with `MMIT-SECURITY-ARCHITECTURE.md` and `MMIT-PPSM.md`).

## 1. Trust Boundaries

MMIT enforces **four explicit trust boundaries**:

1. **TB-1 — Client / External Edge -> Reverse Proxy (TLS 1.3):** Untrusted browser, API client, and external webhook traffic terminates TLS 1.3 at Nginx/Caddy (`deploy/nginx/mmit-tls13.conf` / `deploy/caddy/Caddyfile`). Optional mTLS/PIV client-certificate headers are accepted **only** when the peer socket IP matches `MMIT_TRUSTED_PROXY_CIDRS` (fail-closed `403` + audit event otherwise).
2. **TB-2 — Reverse Proxy -> MMIT Application Process (Loopback `127.0.0.1:8000`):** Runs under a dedicated non-root `mmit` user (`systemd` hardened unit `1.3 OK` or read-only non-root container). Every request passes RBAC, tenant scoping, CSRF/session or scoped Bearer API key checks, and strict CSP (`style-src-attr 'none'`).
3. **TB-3 — MMIT Application -> Local Persistent Storage (`/var/lib/mmit`):**
   - `mmit.db` (SQLite WAL mode, or opt-in SQLCipher / PostgreSQL over TLS): stores operational records, hash-chained audit logs (`v2`), and **AES-256-GCM ciphertext** for all credentials/tokens.
   - `keyring.json` (`0600`, rotatable via `CR-02`/`CR-03`, excluded from self-backups): holds master encryption keys separated from database backups.
4. **TB-4 — MMIT Application -> Managed Infrastructure & Optional Integrations (Outbound Only):**
   - Managed devices (SSHv2, WinRM HTTPS, vendor REST APIs) using vault-decrypted credentials in memory only; never echoed in logs, UI, or API responses.
   - Optional external APIs & webhooks (ServiceNow, NetBox, Jira, PagerDuty, AWS, OIDC IdP, DNS/ACME, outbound webhooks): HTTPS-only with strict SSRF protection (`follow_redirects=False`, private/metadata IP blocking, pinned-IP delivery with TLS SNI).

## 2. Data-Flow Diagram

```mermaid
flowchart LR
  subgraph TB1["TB-1: External / Browser / API Clients"]
    U["Operators / Auditors / Portal Users<br/>(HTTPS TLS 1.3)"]
    A["External API & Webhook Callers<br/>(Bearer mmit_... / HMAC-SHA256)"]
    IDP["Optional OIDC IdP<br/>(PKCE S256 + JWKS)"]
  end

  subgraph TB2["TB-2: Reverse Proxy & Hardened MMIT Runtime"]
    RP["TLS 1.3 Reverse Proxy<br/>(Nginx / Caddy; optional mTLS PIV)"]
    APP["MMIT FastAPI App (non-root)<br/>RBAC · Tenant Isolation · CSP · Rate Limits"]
    RX["Optional Local Listeners<br/>(SNMPv3 Traps UDP 1162 · Syslog 5514)"]
  end

  subgraph TB3["TB-3: Local Data & Keyring (0600)"]
    DB[("SQLite WAL / Opt-in SQLCipher or PG-TLS<br/>Operational Data · Hash-Chained Audit")]
    KR[("keyring.json (0600)<br/>AES-256-GCM Master Keys<br/>Excluded from Self-Backups")]
  end

  subgraph TB4["TB-4: Managed Targets & Optional Integrations"]
    DEV["Managed Servers & Network Gear<br/>(SSHv2 · WinRM HTTPS · Appliance APIs)"]
    EXT["Optional Cloud / ITSM / Webhooks<br/>(HTTPS + SSRF Pinned-IP · HMAC-SHA256)"]
  end

  U -->|TLS 1.3| RP
  A -->|TLS 1.3 + Bearer / HMAC| RP
  RP -->|127.0.0.1:8000 + Trusted CIDR mTLS| APP
  APP <-->|OIDC Discovery / PKCE / JWKS| IDP
  RX -->|Normalized Events| APP
  APP <-->|Parameterized SQL + Ciphertext| DB
  APP <-->|In-Memory Encrypt/Decrypt| KR
  APP -->|Read-Only Checks / Approval-Gated Actions| DEV
  APP -->|Opt-In Sync / Signed Webhooks| EXT
```

## 3. Sensitive Data Handling Rules

- **Credentials & API tokens:** Encrypted with AES-256-GCM before DB write; masked in all UI/API responses; redacted in logs and `test_public_scrub.py`.
- **PII & FTI isolation:** API keys require explicit `pii:read` scope for personal-detail report sections; IRS Pub 1075 FTI tenants enforce mandatory MFA, export classification banners, and a 7-year audit retention floor.
- **Auditor isolation:** Time-bounded Auditor Assessment windows (`B-82`) restrict assigned Auditors to read-only PBC and evidence routes inside their window, blocking all live-ops endpoints.
