# Compliance views and evidence (BETA)

MMIT is a public BETA and works offline first: pages use local assets only, and nothing is loaded from the internet.
MMIT bundles **no CIS Benchmarks or other licensed content**. You import your own licensed files (Library > Upload), and they stay on your server. See `docs/CIS-BENCHMARKS.md`.

Manual checks are not left as a blank "manual" box. MMIT collects what it can as hashed evidence, guides the person who supplies the rest, and records a human decision with an e-signature.

## 1. Compliance workspace

**Compliance > Compliance workspace** (`/compliance/workspace`) shows one tile per framework family: CIS, NIST CSF 2.0, NIST SP 800-171 and SPRS, NIST SP 800-53 Rev 5 and RMF, DISA STIG and SRG, FedRAMP, FIPS 140-3, ISO/IEC 20000-1 and ITIL, and MMIT itself (a draft placeholder).

Each tile shows a status word, up to four numbers and links:

| Status | Meaning |
|---|---|
| Not imported | The framework content is not loaded. |
| No data | Nothing is assigned or assessed yet. |
| Needs attention | An open CAT I exists, a POA&M item is past due, or a signed CIS attestation has expired. |
| Ready | None of the above. |

- Scope: **For my assets** (default) or **Imported library only**. Platform administrators can pick a customer.
- `/compliance/workspace.json` returns the same tiles with the same visibility.
- **Save a snapshot now** stores the CIS Controls pass percentage and shows the change since the previous snapshot.

## 2. Control classes: how each rule is handled

**Compliance > Control coverage** (`/compliance/coverage`) labels every control:

| Class | Meaning | How MMIT handles it |
|---|---|---|
| **A** | A rule can decide it | A deterministic check decides it when one exists. The checklist shows "check not built yet" for class A rules that MMIT does not decide today. |
| **B** | Needs a person; AI may propose | Evidence excerpt, optional AI proposal, e-signed sign-off. |
| **C** | Manual | Guided evidence capture, uploaded proof, e-signed sign-off. |

The **state** column says whether MMIT decides the control today: `decides`, `partial` or `none`. A class describes what is possible; only `decides` means MMIT settles it today.

For the 151 manual-style network STIG rules:

| Bucket | Rules | What MMIT does |
|---|---|---|
| Automatable | 48 | 40 have deterministic checks (pass, fail, not applicable or review). 8 still need review or guided evidence. |
| AI-assisted | 98 | Evidence excerpt from the config, optional AI proposal, human sign-off. |
| Manual | 5 | Evidence excerpt, upload and attestation, human sign-off. |

Checks read the stored configuration or a network compliance scan, read-only. Nothing is sent to a device. When the config cannot prove a point, the check returns **review** instead of guessing.

Pages: `/network-evidence` for network devices and `/linux-evidence` for Linux hosts. Exports: `/compliance/coverage.csv`, `.xlsx`, `/compliance/coverage/worklist.csv`.

## 3. Evidence custody

Every collected or uploaded artifact records how, when and by what it was collected, with its SHA-256. Each artifact has an append-only, hash-chained custody timeline.

| Task | Where |
|---|---|
| See an artifact, its text and custody timeline | `/evidence/{id}` |
| Download it (the `X-Evidence-SHA256` header carries the hash) | `/evidence/{id}/download` |
| Re-check the hash and custody chain | `POST /evidence/{id}/verify` (a failed check raises an alert) |
| Put it on legal hold (a reason is required) | `POST /evidence/{id}/hold` |
| List evidence that is stale or due | `/evidence/stale`, `/evidence/stale.csv` |

- Freshness: **fresh**, **due** (14 days or less left) or **stale**. The maximum age comes from severity (defaults 30 / 90 / 180 days for high / medium / low), or from a per-control override. These ages follow compliance profiles.
- A new collection for the same asset, rule and operation supersedes the older artifact and keeps its file.
- Collected configs are redacted before they are stored. **Uploaded files are stored as given and are not redacted**, so do not upload screenshots that contain passwords or keys.

## 4. Guided evidence capture

Use this for class C controls and anything a machine cannot collect.

1. An ISSO or Admin opens `/capture` and requests evidence: pick the asset, a plan (built-in plans: backup restore test, physical access review, training records) or your own text, the assignee and a due date.
2. The assignee opens `/capture/{id}`, ticks every required item, uploads files and submits.
3. The task waits for sign-off. An ISSO signs it off with an e-signature. **The person who supplied the evidence cannot sign it.** A rejected sign-off returns the task to the assignee.
4. Renewal: a renewal task opens before the sign-off expires. Open tasks due within 3 days, or overdue, raise a daily reminder alert.

Platform admins edit plans at `/capture/plans`.

## 5. OCR for screenshots and PDFs

Screenshots (PNG, JPEG, GIF, BMP, TIFF, WebP), PDFs and text files uploaded as evidence are queued for text extraction. The file type is detected from its content.

- **Engine:** local Tesseract, if installed. It is optional and detected at runtime; MMIT never downloads it. For PDFs, the text layer is read first. A scanned PDF is converted to images and then read by OCR when the tools are present.
- **No engine:** the item is marked as waiting for one. Uploads, text-layer PDFs and plain text still work, and the item can be re-read after you install Tesseract.
  - Debian / Ubuntu: `apt install tesseract-ocr poppler-utils`
  - RHEL family: `dnf install tesseract poppler-utils`
  - No root: unpack the packages and set `ocr_tesseract_path` and `ocr_tessdata_dir`. `/ocr/status.json` shows what was detected.
- **Stored text:** extracted text is redacted, stored as a hashed derived artifact linked to its source, and indexed for search at `/ocr`.
- **Expectations:** a control can have expectations (phrases, patterns, a date within N days, such as "restore test"). Ten generic built-ins ship; platform admins can add more at `/ocr`. Matches produce a **suggested** note and verdict. They never sign anything or fail a control on their own.
- **Review:** `/ocr/result/{rid}` shows the image or PDF next to the extracted text, the support checks, the optional AI proposal with its reasoning and verified quotes, and a pre-filled sign-off form.
- **Verify:** `POST /ocr/item/{id}/verify` re-hashes the source and the extracted text.

## 6. E-signed sign-off

Sign-off happens on the shared route `POST /linux-evidence/{rid}/signoff`, used by Linux evidence, network evidence, guided capture and OCR review.

- Roles: ISSO, Network or Admin for network evidence (Linux evidence has its own role list), checked against the tenant.
- You enter a **decision**, a **note** (required), your **password** (the e-signature) and optionally an attachment (up to 32 MiB).
- **Separation of duties:** the person who requested or supplied the evidence, or who requested an AI proposal, cannot approve it.
- **Expiry:** a sign-off expires after the control's maximum evidence age. An expired sign-off goes back to needing review, the checklist row goes back to Not Reviewed, and an alert is raised.
- A re-run with identical evidence keeps the sign-off, with its original expiry. Changed evidence needs a new sign-off.
- A failed sign-off (wrong password, own-request approval, empty note) stores nothing.

## 7. Optional AI review

AI is **off by default** and never required. Everything above works without it.

- Platform admins configure it at `/settings/ai`: customer opt-in, endpoint, egress policy and usage.
- By default (`local_only`) the endpoint must be on loopback, a link-local or a private address. Redirects are refused.
- AI only proposes for class B controls. The proposal and its reasoning appear next to the evidence, and a person still signs off. If the proposal conflicts with a rule result, the rule result stands.

## 8. Audit package

**Evidence package** (`/evidence-package`) builds a signed package with evidence files and sidecars, the custody log, the chain check, AI runs, sign-off e-signatures, OSCAL assessment results, and `profiles/` and `coverage/` folders.

- **Include files / Hashes only:** hashes only keeps the OSCAL observations and hashes without the artifact files.
- **Compare with:** compares against an earlier package. `GET /evidence-package/{pid}/diff?against={older}` lists added, removed and changed evidence and results.
- Offline checking: `docs/compliance/verify-package.md`.

## 9. Other framework views

- **CIS Controls v8.1 roll-up** (`/compliance/cis-controls`): rolls device checklist status up per safeguard and Control, using the "CIS Controls" mapping from CIS benchmarks **you imported**. MMIT ships only identifiers and its own labels.
- **NIST CSF 2.0 crosswalk** (`/compliance/csf`): an administrator imports NIST's informative-reference file (JSON, CSV, XLSX or ZIP) with a preview before commit. SP 800-53 results roll up into Functions, Categories and Subcategories, with current and target profiles and a gap view. Only the Function and Category structure is bundled.
- **Compliance profiles** (`/settings/profiles`): named bundles of settings where every value shows its source. Preview first; applying is e-signed.
