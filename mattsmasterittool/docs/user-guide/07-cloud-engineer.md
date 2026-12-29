# Cloud engineer

This chapter is for cloud engineers. It explains the AWS cloud posture pages, the multi-cloud posture page, and the sandbox AWS checks that run through the API. It also explains what "sandbox" means in MMIT.

## Review AWS cloud posture

AWS cloud posture is a read-only check of IAM, S3, EC2, security groups, CloudTrail and KMS. It is off by default. Findings are mapped to NIST SP 800-53 and CIS AWS Benchmark control IDs (IDs only).

1. Open **Assets > Cloud accounts and costs** (`/cloud`).
2. Click **AWS cloud posture (read-only)** (`/cloud/aws/posture`). The same page has links for Azure and GCP.
3. Under the target form, enter an **Account label**, a **Region** and an **Auth mode**, then click **Save target**. The target appears under **Posture targets**.
4. Click **Run scan** next to the target.
5. Read **Latest findings**. Filter by **Service**, **Status** or **Severity**, and click **Filter**. **Clear** removes the filters.

[Screenshot: the AWS cloud posture page with posture targets and latest findings]

### What you'll see

- **Posture targets** lists each target with its label, region, auth mode and state.
- **Latest findings** lists the findings from the most recent scan.
- A target that is not enabled does not run. Scans run only when you click **Run scan** or turn on a schedule.

## Review posture across clouds

1. Open **Security & Compliance > Controls**, then **Cloud posture** (`/compliance/cloud-posture`).
2. Click **Run Posture Evaluation**.
3. Read **Rollup by Cloud Provider**, **Rollup by Control Domain** and **Posture Findings**.
4. Filter by **Provider**, **Domain**, **Status** or **Severity**, or search. **Reset** clears the filters.
5. Download the results with **Export CSV** or **Export JSON**.

[Screenshot: the multi-cloud posture page with rollups by provider and control domain]

## What "sandbox" means

Many AWS checks in MMIT are marked `sandbox` or `sim`. This means two things:

- **How they were tested.** They were tested against Moto, which imitates the AWS APIs, not against a real AWS account.
- **How they run.** The API endpoint scores the data you send in the request body. It does not sign in to AWS or read your account.

So a sandbox result is only as good as the data you send. To check a real account, collect the settings yourself, for example with the AWS CLI in read-only mode, and send them in the request.

## Run a sandbox AWS check

1. Get a token with the `compliance:read` scope (Part VII).
2. Send a POST request to the check's endpoint with the items to score. For example, `POST /api/v1/network/aws-ssm-document-share/audit` takes `{"documents": [...]}`.
3. Read the summary counts and the `results` list. Each row has a `risk_level` and a `findings` list.
4. Fix the items with findings, then run the check again.

[Screenshot: a sandbox AWS check result showing risk levels and findings]

## Related API endpoints and scopes

| Endpoint | Scope | What it does |
|---|---|---|
| `GET /api/v1/cloud/aws/posture` | `compliance:read` | List AWS cloud posture scan runs |
| `GET /api/v1/cloud/aws/findings` | `compliance:read` | List AWS cloud posture findings |
| `GET /api/v1/cloud/azure/posture` | `compliance:read` | List Azure cloud posture scan runs |
| `GET /api/v1/cloud/gcp/posture` | `compliance:read` | List GCP cloud posture scan runs |
| `POST /api/v1/network/aws-ssm-document-share/audit` | `compliance:read` | Sandbox check for SSM documents shared with all accounts |
