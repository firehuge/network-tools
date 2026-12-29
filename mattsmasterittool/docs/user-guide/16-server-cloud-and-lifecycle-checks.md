# Server, cloud and lifecycle checks

This part is a reference for the server, cloud posture and software lifecycle checks. It explains the pages you use for each area, step by step, and then lists the checks. The lists are generated from the code when the PDF is built, so they match the release the guide was built from.

Each generated list shows a testing tier, using the labels of Appendix B: **Live device**, **Public API**, **Sandbox or simulated**, and **Not yet tested (logic only)**. The tier comes from the testing matrix in the repository when the matrix names the check. Otherwise, a check that the automated test suites exercise is marked **Sandbox or simulated**, and an AWS auditor tested with Moto is marked **Sandbox or simulated (Moto-simulated AWS)**. A check with neither is marked **Not yet tested (logic only)**. A description that says "live" describes the data source the check reads, such as a public release feed. It does not mean the check was tested live.

## Server checks

Server checks cover the servers and PCs that run the MMIT agent: their installed software, pending updates and patch jobs. The agent reports over outbound HTTPS 443 and picks up jobs on its next check-in, so servers need no inbound port. Firewalls, switches and routers are patched from **Network & Servers > Patching > Network devices** instead.

### Review server patch status

To see which servers are missing security updates:

1. Open **Network & Servers > Patching > Servers** (`/patching`). The page title is **Server patching**.
2. Read the summary at the top: **Servers**, **% Compliant**, **Pending security updates**, **Pending regular updates** and **Reboot required**. A server is compliant when it has 0 pending security updates.
3. Under **Servers**, filter by patch group or by **OS** (Linux or Windows) and click **Filter**.
4. Read each server's row: **Security**, **Regular**, **Reboot**, **Last checked**, **Last patched** and **Status** (**Compliant**, **Missing security updates** or **Not checked**).
5. Click **Patch Compliance CSV** to download the list.

[Screenshot: the Server patching page with the summary, patch groups and server list]

If the list says "No servers with the MMIT agent yet", no agent has reported inventory. Add one from **Network & Servers > Monitoring > Devices** with **Add Agent (servers & PCs)**. A server that shows **Not checked** has an agent but no update check result yet. Click **Refresh** on its row to queue an inventory refresh.

### Look up installed software

To find which servers have a program or package installed:

1. Open **Assets > Software & licenses > Software** (`/software`), or click **Software inventory** on the Server patching page.
2. Enter a **Software name**, or pick a **Server / asset**, **Patch group**, **OS family** or **Publisher / vendor**. Click **Filter**.
3. Switch between the view by software and the view by server with the view links above the table.
4. Click **Export CSV** to download every matching row. The page shows at most the first 5,000 rows.

[Screenshot: the Software inventory page filtered by software name]

If the page says "No software inventory yet", install or upgrade the MMIT agent, or run a credentialed scan.

### Create a patch group

To group servers by environment, with a maintenance window and a reboot policy:

1. On **Server patching**, click **New patch group**.
2. Enter a **Name** and a **Description**.
3. Choose the **OS scope**: all, Linux or Windows.
4. Choose the **Reboot policy**: **Never reboot**, **Prompt / manual** or **Reboot if required**.
5. Choose the **Maintenance window day** and the **Maintenance window start (24h)**.
6. Leave **Automatic patch run in this window** unticked unless you want scheduled runs. It is off by default, and a missed window is skipped, never caught up.
7. Tick the **Servers** that belong to the group, then click **Save group**.

Only users in the Server group, and admins, can save groups or queue jobs.

### Refresh, dry-run and patch

Patch jobs are queued in MMIT and run by the agent on its next check-in, about a minute later.

1. On **Server patching**, find the server or the patch group.
2. Click **Refresh** to queue an inventory refresh, or **Dry-run** to preview the updates without installing them.
3. To prepare an approval, click **CR** (or **Create Change Request** for a group). MMIT drafts a change with the pending updates for each server and opens it.
4. To install updates, click **Patch** (or **Queue patch run** for a group). MMIT asks you to type `PATCH` to confirm, because the job installs updates on the server.
5. Open the job in **Patch history** to see its status and output. While the agent has not picked it up, the output says "Waiting for the agent".

[Screenshot: a patch job page with its status and captured output]

Common messages:

- "Type PATCH to confirm a patch run": the confirmation text was missing or different. Nothing was queued.
- A patch run installs updates only if the server opted in when the agent was installed, with `MMIT_ENABLE_PATCHING=1`. Without that, the agent does not install updates.
- A job of the same type that is already queued or sent for the same server is not queued twice.

### Server check list

<!-- generated: server-checks -->

## Cloud posture checks

Cloud posture checks read cloud accounts and report settings that fail a control, such as missing MFA, public storage or missing encryption. They are read-only and opt-in. Findings show control IDs only, with no licensed benchmark text.

### Run an AWS cloud posture scan

1. Open **Assets > Cloud > Cloud accounts and costs** (`/cloud`).
2. Click **AWS cloud posture (read-only)** (`/cloud/aws/posture`).
3. Open **Add AWS posture target**. Enter an **Account label** and a **Region**.
4. Choose an **Auth mode**: **Default credential chain (env / instance role)**, **STS AssumeRole (read-only ARN)** or **Vault-referenced credential**. For AssumeRole, enter the **Role ARN** and optionally an **External ID**. For a vault credential, enter the **Vault credential ID**.
5. Tick **Enable target** and click **Save target**. Use read-only access only.
6. In **Posture targets**, click **Enable** if the target is disabled, then **Run scan**.
7. Read **Latest findings**. Filter by **Service**, **Status** or **Severity**. **Scan history** lists earlier runs with their passed and failed counts.

[Screenshot: the AWS cloud posture page with posture targets and latest findings]

A disabled target does not scan. If a run fails, **Scan history** shows the error, for example missing credentials or boto3 not installed. Secret keys are never shown on the page.

### Run an Azure or GCP cloud posture scan

1. On **Cloud accounts and costs**, click **Azure cloud posture (read-only)** (`/cloud/azure/posture`) or **GCP cloud posture (read-only)** (`/cloud/gcp/posture`).
2. Open **Add Azure posture target** or **Add GCP posture target**. Enter a **Target label**, the subscription or project, a **Region / location** and the **Partition** (commercial or government).
3. Choose an **Auth mode**: **Default credentials (env / ADC)**, **Vault-referenced credential** or **Connected Cloud & FinOps account**.
4. Tick **Enable target**, click **Save target**, then click **Run scan**.
5. Read **Latest findings** and **Scan history**.

[Screenshot: the Azure cloud posture page with its targets]

### Evaluate posture across clouds

The multi-cloud posture evaluator checks the cloud inventory already stored in MMIT. It makes no outbound calls.

1. Open **Security & Compliance > Compliance > Controls**, then the **Cloud posture** link (`/compliance/cloud-posture`). The page title is **Multi-Cloud Posture Evaluator**.
2. Click **Run Posture Evaluation**.
3. Read **Rollup by Cloud Provider**, **Rollup by Control Domain** and **Posture Findings**.
4. Filter by **Provider**, **Domain**, **Status** or **Severity**, or search. **Reset** clears the filters.
5. Download **Export CSV** or **Export JSON**.

[Screenshot: the Multi-Cloud Posture Evaluator with rollups by provider and control domain]

If the page says no evaluation run is recorded yet, click **Run Posture Evaluation**. If the inventory holds no cloud resources, connect an account on **Cloud accounts and costs** and click **Sync** first.

### Work with SBOMs

1. Open **Security & Compliance > Contractor security > Software & vendor risk** (`/sbom`).
2. Under **SBOMs**, choose the CycloneDX or SPDX JSON file, optionally enter a product name and pick a vendor, then click **Upload**.
3. Click **Re-match vulns** to match components against the vulnerability feed again.
4. Click **Scan Agent SBOMs** (the button names the OSV vulnerability database) to check the software reported by agents, and **Prioritize with EPSS & CISA KEV** to rank the results.
5. Click **Run check & alert** to check for overdue vendor assessments, expired attestations and new critical SBOM vulnerabilities.

[Screenshot: the Software and vendor risk page with uploaded SBOMs and vendor risk scores]

### Cloud posture check list

<!-- generated: cloud-posture-checks -->

## Lifecycle checks

Lifecycle checks compare hardware, operating systems, firmware and software with vendor end-of-life dates. MMIT never writes lifecycle dates on its own: a lookup shows a preview, and the dates are saved only when you accept them.

### Look up lifecycle dates for one asset

1. Open **Assets > All assets**, open the asset, and find **Vendor lifecycle dates**. Or open the asset's **Vendor lifecycle** page (`/assets/<id>/lifecycle`).
2. Click **Look up lifecycle dates** (or **Look up lifecycle**). Hardware (vendor and model) and the OS or firmware version are matched separately.
3. Review the preview. Each row shows the scope, the milestone, the proposed date, the vendor term, the current value and the source.
4. Untick any row you do not want. Tick **Also set CMDB eol_date from selected Overall EOL** if you want that.
5. Click **Accept and fill** (or **Accept selected** on the full preview page).

[Screenshot: a lifecycle preview with proposed dates and the accept button]

If the preview says "No matches from configured sources", the vendor, model or version was not found. Check the vendor and model on the asset. The Cisco EoX adapter is off by default and needs your own Cisco API credentials, set by a platform admin under **Admin > System > Lifecycle rules**.

### Look up lifecycle dates for several assets

1. Open **Assets > All assets** (`/assets`).
2. Tick the assets, up to 100 at a time.
3. Click **Look up lifecycle for selected**. MMIT opens the **Bulk lifecycle preview**. Nothing is written yet.
4. Tick the rows to accept. Tick **Also update each asset's eol_date when Overall EOL is accepted** if you want that.
5. Click **Accept selected**, or **Cancel — discard**.

### Read the end-of-life dashboard

1. Open **Assets > Lifecycle > End of life** (`/assets/lifecycle/eol`). The page title is **CMDB lifecycle / EOL**.
2. Click a status to filter: **Supported**, **Nearing end of sale/support**, **Past end of life / support**, **No lifecycle dates yet** or **Hardware EOL**.
3. Click **Lifecycle** on a row to open that asset's vendor lifecycle page.
4. Click **Export CSV** to download the list.

[Screenshot: the CMDB lifecycle / EOL dashboard with status counts]

If the dashboard says "No lifecycle dates in the CMDB yet", look up and accept lifecycle dates first.

A scheduled refresh, when a platform admin turns it on under **Lifecycle rules**, only flags dates that changed upstream under **Refresh flags**. It does not apply them. Click **Ack** after you review a flag.

### Use the end-of-life risk radar

1. Open **Assets > All assets** and click **EoL Risk Radar** (`/assets/eol-radar`).
2. Under **Offline-First EoL Catalog Importer**, choose an EoL catalog JSON file (10 MiB max). For a single-product file, enter the **Product Slug**. Click **Import EoL Catalog**.
3. Read the counts: **Already EoL (P0)**, **Expiring <= 90d (P1)**, **Expiring <= 180d (P2)** and **Promoted to POA&M**.
4. Filter **Lifecycle Risk Matches** by **Risk Bucket**, **Source** or **Product**, or search.
5. Click **Promote to POA&M** on a row, or **Promote All EoL / <= 90d to POA&M**.
6. Download **Export CSV** or **Export JSON (SHA-256)**.

[Screenshot: the end-of-life risk radar summary cards]

The optional live feed sync is off by default. Leave it off on an offline server and import catalog files instead. If the matches table says "No EoL lifecycle matches found", import a catalog first.

### Lifecycle check list

<!-- generated: lifecycle-checks -->
