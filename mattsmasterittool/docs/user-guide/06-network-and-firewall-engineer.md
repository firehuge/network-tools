# Network and firewall engineer

This chapter walks a network or firewall engineer through the firewall checks in MMIT: analyzing a firewall rulebase, reading rule hygiene findings, and running the firewall and DNS audit checks through the API. MMIT reads firewalls; it does not change them unless an admin approves a change.

## Analyze a firewall rulebase

The **Firewall rules** page pulls firewall rules read-only and flags risky, unused, shadowed or overly broad rules.

1. Open **Network & Servers > Firewall rules** (`/fwrules`).
2. To pull a fresh config, pick a firewall in the retrieval list, choose a method (**Auto (backup connection → API → SSH)**, **API only** or **SSH only**), and click **Retrieve config**. The result appears under **Recent retrievals**.
3. To analyze a rulebase, pick the device, or leave it as **(no device)** if you are uploading a file.
4. Choose the format: **auto-detect**, **PAN-OS XML**, **PAN-OS set**, **FortiGate command-line config** or **CSV**.
5. Use the latest config backup, upload a rulebase file, or paste the rulebase text.
6. Click **Analyze**. MMIT opens the analysis page, titled **Analysis #** followed by its number.

[Screenshot: the Firewall rules page with the retrieval list and the Analyze form]

### What you'll see

- The **Analyses** list on `/fwrules` shows each past analysis with its device, time and finding counts.
- The analysis page shows the **Rulebase** and a list of **Recommendations**.
- **Pull live (PAN/FGT API)** pulls the current rules from a Palo Alto or FortiGate firewall for comparison.
- **Create cleanup change from selected** opens a change request for the recommendations you select. Nothing changes on the firewall until that change is approved and carried out.

[Screenshot: an analysis page with the rulebase and recommendations]

## Read rule hygiene findings

1. On `/fwrules`, click **Rule hygiene analyzer** (`/network/rule-hygiene`).
2. Use the filters and click **Filter** to narrow the list. **Reset** clears them.
3. Read the **Rule Hygiene Findings** table. Its columns are **Severity**, **Vendor**, **Device**, **Rule (#)**, **Finding**, **Detail** and **Remediation**.
4. Export the list with **Export CSV** or **Export JSON**, or download **NIST SP 800-41 Evidence (.md)**.

The same page links to **Remediation plans**, **Network intelligence** and the pre-flight policy diff page. Other checks linked from `/fwrules` are **Exposure cross-check**, **Application path tracing**, **Segmentation matrix**, **NAT & route audit**, **VPN posture audit** and **Routing & CoPP audit**.

[Screenshot: the rule hygiene findings table with severity and remediation columns]

## Run a firewall or DNS audit through the API

Many firewall and DNS checks have no page in the menu. You run them through the API with a token that has the `compliance:read` scope. See Part VII for tokens.

There are two kinds:

- **Live checks** query a public service when you call them. For example, `POST /api/v1/network/cf-doh-nimloc/audit` queries Cloudflare DNS-over-HTTPS for old NIMLOC records (DNS type 32) and checks DNSSEC validation.
- **Sandbox checks** score data that you send in the request. They do not connect to a cloud account. See the cloud engineer chapter for what "sandbox" means.

### Live DNS check

1. Send a POST request to `/api/v1/network/cf-doh-nimloc/audit` with a JSON body that lists the domains, for example `{"domains": ["your-domain"]}`. MMIT checks at most 10 domains per call. If you send no domains, it checks one default domain.
2. To score DNS answers you already have, without any network lookup, send `{"responses": [{"domain": "...", "response": {...}}]}`. The result then shows `"mode": "offline-payload"`.
3. Read `results`. Each row has the domain, the DNS status, whether DNSSEC is validated (`dnssec_ad`), the NIMLOC record count, a `risk_level` and a list of `findings`.
4. For a Markdown table of the default check, open `/network/cf-doh-nimloc/report.md`.

### Sandbox AWS check

1. Send a POST request to `/api/v1/network/aws-ssm-document-share/audit` with the documents to score, for example `{"documents": [{"Name": "doc-private", "AccountIds": []}]}`.
2. Read `results`. A document whose `AccountIds` includes `all` is shared with every AWS account. It gets `risk_level` `high` and a finding. Other documents get `pass`.
3. The summary counts the documents, the publicly shared documents and the high-risk documents.

### Reading findings

- `risk_level` is `high` when the check found a problem and `pass` when it did not.
- `findings` holds one plain sentence per problem, naming the item.
- The summary counts at the top (`high_risk_count` and similar) tell you how many rows need work.

## Related API endpoints and scopes

| Endpoint | Scope | What it does |
|---|---|---|
| `POST /api/v1/network/cf-doh-nimloc/audit` | `compliance:read` | Live Cloudflare DNS-over-HTTPS NIMLOC and DNSSEC check |
| `POST /api/v1/network/aws-ssm-document-share/audit` | `compliance:read` | Sandbox check for SSM documents shared with all accounts |
| `GET /network/cf-doh-nimloc/report.md` | Browser session | Markdown table of the default DNS check |
| `GET /network/aws-ssm-document-share/report.md` | Browser session | Markdown table of a sample sandbox result |

Part IV lists the firewall and network checks by vendor or area, with the testing tier of each check.
